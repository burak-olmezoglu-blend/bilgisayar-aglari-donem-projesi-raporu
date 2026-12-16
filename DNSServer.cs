using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace DNSServer
{
    abstract class Host
    {
        protected const string PROMPT = ";) ";

        protected IPAddress IP;
        protected Dictionary<string, string> Config;


        protected static Dictionary<string, string> LoadFromConfig(string fileName)
        {
            var config = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            string configFilePath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, fileName);
            if (!File.Exists(configFilePath))
            {
                Console.WriteLine("{0} bulunamadı, varsayılanlar kullanılıyor.", fileName);
                return config;
            }

            foreach (string line in File.ReadAllLines(configFilePath))
            {
                string[] parts = line.Split(new[] { '=' }, 2);
                if (parts.Length == 2)
                {
                    config[parts[0].Trim()] = parts[1].Trim();
                }
            }

            return config;
        }

        public void Run()
        {
            while (true)
            {
                Console.Write(PROMPT);
                string line = Console.ReadLine();
                if (line == null)
                {
                    break;
                }

                line = line.Trim();
                if (line == "exit" || line == "quit")
                {
                    break;
                }
                if (line.Length > 0)
                {
                    string response = Execute(line);
                    Console.WriteLine(response);
                }
            }
        }

        protected virtual string Execute(string line)
        {
            if (line == "show ip")
            {
                return string.Format("IP Adresi: {0}", IP);
            }
            if (line.StartsWith("echo "))
            {
                return line.Substring(5);
            }
            return string.Format("Bilinmeyen komut: {0}", line);
        }
    }

    abstract class StaticHost : Host
    {

        protected int port;

        protected StaticHost(string[] args, string configFileName, string defaultIp, int defaultPort)
        {
            try
            {
                Config = LoadFromConfig(configFileName);
                IP = IPAddress.Parse(defaultIp);
                if (Config.ContainsKey("ip"))
                {
                    IP = IPAddress.Parse(Config["Ip"]);
                    //IPAddress.TryParse(Config["ip"], out IP);
                }
                if (args.Length > 0)
                {
                    IP = IPAddress.Parse(args[0]);
                    //IPAddress.TryParse(args[0], out IP);
                }

                if (Config.ContainsKey("port"))
                {
                    port = int.Parse(Config["port"]);
                }
                else
                {
                    port = defaultPort;
                }
            }
            catch (Exception e)
            {
                Console.WriteLine("HATA MESAJI: " + e.Message);
                Environment.Exit(1);
            }
        }

        protected abstract void StartService();
    }

    class DNSServer : StaticHost
    {
        private const int TYPE_A = 1;
        private const int TYPE_NS = 2;
        private const int TYPE_PTR = 12;
        private const int TTL = 3600;

        private UdpClient udp;
        private Dictionary<string, IPAddress> aRecords =
            new Dictionary<string, IPAddress>(StringComparer.OrdinalIgnoreCase);
        private Dictionary<string, string> nsRecords =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        private DNSServer(string[] args, string configFileName, string defaultIp, int defaultPort)
            : base(args, configFileName, defaultIp, defaultPort)
        {
            LoadRecords(configFileName);
        }

        // a= ve ns= satırları birden fazla olabildiği için Dictionary'li LoadFromConfig işe yaramaz
        private void LoadRecords(string configFileName)
        {
            string path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, configFileName);
            if (!File.Exists(path)) return;

            foreach (string raw in File.ReadAllLines(path))
            {
                string line = raw.Trim();
                if (line.Length == 0 || line.StartsWith("#")) continue;

                string[] kv = line.Split(new[] { '=' }, 2);
                if (kv.Length != 2) continue;

                string key = kv[0].Trim().ToLowerInvariant();
                string[] val = kv[1].Trim().Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);

                try
                {
                    if (key == "a" && val.Length == 2)
                    {
                        aRecords[val[0].TrimEnd('.')] = IPAddress.Parse(val[1]);
                    }
                    else if (key == "ns" && val.Length == 2)
                    {
                        nsRecords[val[0].TrimEnd('.')] = val[1].TrimEnd('.');
                    }
                }
                catch (Exception e)
                {
                    Console.WriteLine("Geçersiz kayıt satırı atlandı: {0} ({1})", raw, e.Message);
                }
            }
        }

        protected override void StartService()
        {
            try
            {
                udp = new UdpClient(new IPEndPoint(IP, port));
            }
            catch (Exception e)
            {
                Console.WriteLine("DNS başlatılamadı: " + e.Message);
                Environment.Exit(1);
            }

            var thread = new Thread(Listen);
            thread.IsBackground = true;
            thread.Start();

            Console.WriteLine("DNS listening on {0}:{1} ({2} A, {3} NS kaydı)",
                              IP, port, aRecords.Count, nsRecords.Count);
        }

        private void Listen()
        {
            while (true)
            {
                IPEndPoint sender = new IPEndPoint(IPAddress.Any, 0);
                byte[] data = null;

                try
                {
                    data = udp.Receive(ref sender);
                }
                catch (SocketException)
                {
                    continue;   // Windows'ta istemci portu kapanınca gelen 10054 gibi hatalar
                }
                catch (Exception e)
                {
                    Console.WriteLine("DNS alma hatası: " + e.Message);
                    continue;
                }

                try
                {
                    byte[] response = HandleQuery(data, sender);
                    if (response != null)
                    {
                        udp.Send(response, response.Length, sender);
                    }
                }
                catch (Exception e)
                {
                    Console.WriteLine("DNS hata ({0}): {1}", sender, e.Message);
                }
            }
        }

        private byte[] HandleQuery(byte[] q, IPEndPoint sender)
        {
            // ---- 1) SORUYU ÇÖZ ----
            if (q.Length < 12) return null;

            int id = ReadU16(q, 0);
            int flags = ReadU16(q, 2);
            int qdCount = ReadU16(q, 4);
            if ((flags & 0x8000) != 0 || qdCount != 1) return null;   // cevap paketi ya da tuhaf paket

            int pos = 12;
            string name = ReadName(q, ref pos);
            if (pos + 4 > q.Length) return null;
            int qType = ReadU16(q, pos);
            int questionEnd = pos + 4;       // soru bölümü burada biter (QCLASS dahil)

            // ---- 2) KAYITLARA BAK ----
            string key = name.TrimEnd('.');
            var answers = new List<byte>();
            var additional = new List<byte>();
            int anCount = 0;
            int arCount = 0;
            int rcode = 0;
            string result;
            IPAddress ip;
            string target;

            if (qType == TYPE_A && aRecords.TryGetValue(key, out ip))
            {
                AddRecord(answers, key, TYPE_A, ip.GetAddressBytes());
                anCount = 1;
                result = ip.ToString();
            }
            else if (qType == TYPE_NS && nsRecords.TryGetValue(key, out target))
            {
                AddRecord(answers, key, TYPE_NS, EncodeName(target));
                anCount = 1;
                result = target;

                if (aRecords.TryGetValue(target, out ip))      // sunucunun IP'sini "ek bölüm"e koy
                {
                    AddRecord(additional, target, TYPE_A, ip.GetAddressBytes());
                    arCount = 1;
                }
            }
            else if (qType == TYPE_PTR && TryReverseLookup(key, out target))
            {
                AddRecord(answers, key, TYPE_PTR, EncodeName(target));
                anCount = 1;
                result = target;
            }
            else if (aRecords.ContainsKey(key) || nsRecords.ContainsKey(key))
            {
                result = "NOERROR";    // isim var ama bu türde kayıt yok (örn. AAAA sorgusu)
            }
            else
            {
                rcode = 3;             // NXDOMAIN: böyle bir isim yok
                result = "NXDOMAIN";
            }

            Console.WriteLine("DNS query from {0}: {1} {2} -> {3} ({4} ans)",
                              sender, TypeName(qType), key, result, anCount);

            // ---- 3) CEVABI OLUŞTUR ----
            var r = new List<byte>();
            WriteU16(r, id);                                           // aynı ID
            WriteU16(r, 0x8000 | 0x0400 | (flags & 0x0100) | 0x0080 | rcode);
            //            QR=1    AA=1     RD (kopya)         RA=1      RCODE
            WriteU16(r, 1);                                            // soru sayısı
            WriteU16(r, anCount);                                      // cevap sayısı
            WriteU16(r, 0);                                            // otorite sayısı
            WriteU16(r, arCount);                                      // ek bölüm sayısı

            for (int i = 12; i < questionEnd; i++)                     // soruyu aynen geri kopyala
            {
                r.Add(q[i]);
            }
            r.AddRange(answers);
            r.AddRange(additional);
            return r.ToArray();
        }

        // "3.0.0.127.in-addr.arpa" -> 127.0.0.3 -> a= kaydındaki ilk isim
        private bool TryReverseLookup(string name, out string host)
        {
            host = null;
            const string suffix = ".in-addr.arpa";
            if (!name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)) return false;

            string[] octets = name.Substring(0, name.Length - suffix.Length).Split('.');
            if (octets.Length != 4) return false;
            Array.Reverse(octets);

            IPAddress ip;
            if (!IPAddress.TryParse(string.Join(".", octets), out ip)) return false;

            foreach (KeyValuePair<string, IPAddress> kv in aRecords)
            {
                if (kv.Value.Equals(ip))
                {
                    host = kv.Key;
                    return true;
                }
            }
            return false;
        }

        private static string TypeName(int t)
        {
            switch (t)
            {
                case TYPE_A: return "A";
                case TYPE_NS: return "NS";
                case TYPE_PTR: return "PTR";
                default: return "QTYPE" + t;
            }
        }

        // ---- byte yardımcıları (DNS sayıları büyük uçlu / network order) ----
        private static int ReadU16(byte[] b, int pos)
        {
            return (b[pos] << 8) | b[pos + 1];
        }

        private static void WriteU16(List<byte> o, int v)
        {
            o.Add((byte)(v >> 8));
            o.Add((byte)(v & 0xFF));
        }

        private static void WriteU32(List<byte> o, int v)
        {
            o.Add((byte)(v >> 24));
            o.Add((byte)(v >> 16));
            o.Add((byte)(v >> 8));
            o.Add((byte)v);
        }

        // [3]www[2]ex[0] -> "www.ex"   (pos ilerler)
        private static string ReadName(byte[] b, ref int pos)
        {
            var parts = new List<string>();
            while (b[pos] != 0)
            {
                int len = b[pos];
                if (len > 63) throw new FormatException("Desteklenmeyen isim biçimi");
                parts.Add(Encoding.ASCII.GetString(b, pos + 1, len));
                pos += len + 1;
            }
            pos++;   // sondaki 0
            return string.Join(".", parts);
        }

        // "www.ex" -> [3]www[2]ex[0]
        private static void WriteName(List<byte> o, string name)
        {
            foreach (string label in name.Split('.'))
            {
                o.Add((byte)label.Length);
                o.AddRange(Encoding.ASCII.GetBytes(label));
            }
            o.Add(0);
        }

        private static byte[] EncodeName(string name)
        {
            var tmp = new List<byte>();
            WriteName(tmp, name);
            return tmp.ToArray();
        }

        // bir kaynak kaydı: isim, tür, sınıf, TTL, veri uzunluğu, veri
        private static void AddRecord(List<byte> o, string name, int type, byte[] rdata)
        {
            WriteName(o, name);
            WriteU16(o, type);
            WriteU16(o, 1);              // sınıf IN
            WriteU32(o, TTL);
            WriteU16(o, rdata.Length);
            o.AddRange(rdata);
        }

        static void Main(string[] args)
        {
            var server = new DNSServer(args, "DNSServer.conf", "127.0.0.3", 53);
            server.StartService();
            server.Run();
        }
    }
}
