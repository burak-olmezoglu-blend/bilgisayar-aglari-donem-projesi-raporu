using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace DHCPServer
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

    // DHCP paketi: 236 byte sabit başlık + 4 byte "magic cookie" + seçenekler (kod, uzunluk, veri) + 255
    class DhcpPacket
    {
        // mesaj türleri (seçenek 53'ün değeri)
        public const byte DISCOVER = 1;
        public const byte OFFER = 2;
        public const byte REQUEST = 3;
        public const byte DECLINE = 4;
        public const byte ACK = 5;
        public const byte NAK = 6;
        public const byte RELEASE = 7;

        // seçenek kodları
        public const byte OPT_MASK = 1;
        public const byte OPT_ROUTER = 3;
        public const byte OPT_REQUESTED_IP = 50;
        public const byte OPT_LEASE_TIME = 51;
        public const byte OPT_MESSAGE_TYPE = 53;
        public const byte OPT_SERVER_ID = 54;
        public const byte OPT_PARAM_LIST = 55;
        public const byte OPT_END = 255;

        private const int HEADER_LENGTH = 240;   // 236 + 4 (magic cookie)
        private const int MIN_PACKET_LENGTH = 300;

        public byte Op;                              // 1 = istek, 2 = cevap
        public uint Xid;                             // işlem numarası (istek ve cevabı eşleştirir)
        public ushort Flags;
        public IPAddress Ciaddr = IPAddress.Any;     // istemcinin şu anki IP'si (renew, release)
        public IPAddress Yiaddr = IPAddress.Any;     // sunucunun "senin IP'n" dediği adres
        public IPAddress Siaddr = IPAddress.Any;     // sunucunun IP'si
        public byte[] Chaddr = new byte[6];          // istemcinin MAC adresi
        public byte MessageType;                     // DISCOVER, OFFER, ...
        public Dictionary<byte, byte[]> Options = new Dictionary<byte, byte[]>();

        // byte dizisinden paket çıkar
        public static DhcpPacket Parse(byte[] b)
        {
            if (b.Length < HEADER_LENGTH)
            {
                throw new FormatException("DHCP paketi çok kısa");
            }
            if (b[236] != 99 || b[237] != 130 || b[238] != 83 || b[239] != 99)
            {
                throw new FormatException("magic cookie yok");
            }

            var p = new DhcpPacket();
            p.Op = b[0];
            p.Xid = ReadU32(b, 4);
            p.Flags = (ushort)((b[10] << 8) | b[11]);
            p.Ciaddr = ReadIp(b, 12);
            p.Yiaddr = ReadIp(b, 16);
            p.Siaddr = ReadIp(b, 20);
            Array.Copy(b, 28, p.Chaddr, 0, 6);

            int pos = HEADER_LENGTH;
            while (pos < b.Length && b[pos] != OPT_END)
            {
                byte code = b[pos];
                if (code == 0)                       // PAD
                {
                    pos++;
                    continue;
                }
                if (pos + 1 >= b.Length) break;
                int len = b[pos + 1];
                if (pos + 2 + len > b.Length) throw new FormatException("seçenek paket dışına taşıyor");

                byte[] val = new byte[len];
                Array.Copy(b, pos + 2, val, 0, len);
                p.Options[code] = val;
                pos += 2 + len;
            }

            if (p.Options.ContainsKey(OPT_MESSAGE_TYPE) && p.Options[OPT_MESSAGE_TYPE].Length == 1)
            {
                p.MessageType = p.Options[OPT_MESSAGE_TYPE][0];
            }
            return p;
        }

        // paketi byte dizisine çevir
        public byte[] ToBytes()
        {
            byte[] b = new byte[HEADER_LENGTH];
            b[0] = Op;
            b[1] = 1;      // donanım türü: Ethernet
            b[2] = 6;      // MAC adresi uzunluğu
            b[3] = 0;      // hops
            WriteU32(b, 4, Xid);
            b[10] = (byte)(Flags >> 8);
            b[11] = (byte)(Flags & 0xFF);
            Array.Copy(Ciaddr.GetAddressBytes(), 0, b, 12, 4);
            Array.Copy(Yiaddr.GetAddressBytes(), 0, b, 16, 4);
            Array.Copy(Siaddr.GetAddressBytes(), 0, b, 20, 4);
            // 24..27 giaddr = 0
            Array.Copy(Chaddr, 0, b, 28, 6);
            // 34..235 chaddr'ın kalanı, sname, file = 0
            b[236] = 99; b[237] = 130; b[238] = 83; b[239] = 99;   // magic cookie

            var o = new List<byte>(b);
            o.Add(OPT_MESSAGE_TYPE);
            o.Add(1);
            o.Add(MessageType);
            foreach (KeyValuePair<byte, byte[]> kv in Options)
            {
                if (kv.Key == OPT_MESSAGE_TYPE) continue;
                o.Add(kv.Key);
                o.Add((byte)kv.Value.Length);
                o.AddRange(kv.Value);
            }
            o.Add(OPT_END);
            while (o.Count < MIN_PACKET_LENGTH) o.Add(0);
            return o.ToArray();
        }

        // ---- seçenek yardımcıları ----
        public void SetIp(byte code, IPAddress ip)
        {
            Options[code] = ip.GetAddressBytes();
        }

        public void SetUInt(byte code, uint v)
        {
            Options[code] = new byte[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v };
        }

        public IPAddress GetIp(byte code)
        {
            byte[] v;
            if (Options.TryGetValue(code, out v) && v.Length == 4) return new IPAddress(v);
            return null;
        }

        public uint GetUInt(byte code, uint defaultValue)
        {
            byte[] v;
            if (Options.TryGetValue(code, out v) && v.Length == 4) return ReadU32(v, 0);
            return defaultValue;
        }

        // ---- byte yardımcıları (sayılar büyük uçlu) ----
        private static uint ReadU32(byte[] b, int pos)
        {
            return ((uint)b[pos] << 24) | ((uint)b[pos + 1] << 16) | ((uint)b[pos + 2] << 8) | b[pos + 3];
        }

        private static void WriteU32(byte[] b, int pos, uint v)
        {
            b[pos] = (byte)(v >> 24);
            b[pos + 1] = (byte)(v >> 16);
            b[pos + 2] = (byte)(v >> 8);
            b[pos + 3] = (byte)v;
        }

        private static IPAddress ReadIp(byte[] b, int pos)
        {
            return new IPAddress(new byte[] { b[pos], b[pos + 1], b[pos + 2], b[pos + 3] });
        }

        // ---- MAC adresi yardımcıları ----
        public static string MacToString(byte[] mac)
        {
            var parts = new string[mac.Length];
            for (int i = 0; i < mac.Length; i++)
            {
                parts[i] = mac[i].ToString("X2");
            }
            return string.Join(":", parts);
        }

        // "06:BF:B5:97:1F:CC" ya da "06-BF-B5-97-1F-CC"
        public static bool TryParseMac(string text, out byte[] mac)
        {
            mac = null;
            string[] parts = text.Split(new[] { ':', '-' });
            if (parts.Length != 6) return false;

            byte[] result = new byte[6];
            for (int i = 0; i < 6; i++)
            {
                if (!byte.TryParse(parts[i], System.Globalization.NumberStyles.HexNumber, null, out result[i]))
                {
                    return false;
                }
            }
            mac = result;
            return true;
        }

        public static string TypeName(byte type)
        {
            switch (type)
            {
                case DISCOVER: return "DHCPDISCOVER";
                case OFFER: return "DHCPOFFER";
                case REQUEST: return "DHCPREQUEST";
                case DECLINE: return "DHCPDECLINE";
                case ACK: return "DHCPACK";
                case NAK: return "DHCPNAK";
                case RELEASE: return "DHCPRELEASE";
                default: return "DHCP(" + type + ")";
            }
        }
    }
    class Lease
    {
        public string Mac;
        public IPAddress Ip;
        public DateTime Expires;
    }
    class DHCPServer : StaticHost
    {
        private const int OFFER_SECONDS = 30;     // yapılan teklif bu kadar süre bekler

        private UdpClient udp;
        private readonly object sync = new object();
        private Dictionary<string, Lease> leases = new Dictionary<string, Lease>();   // MAC -> onaylanmış kiralama
        private Dictionary<string, Lease> offers = new Dictionary<string, Lease>();   // MAC -> henüz onaylanmamış teklif

        private uint poolStart;
        private uint poolEnd;
        private int leaseSeconds;
        private IPAddress mask;
        private IPAddress gateway;

        private DHCPServer(string[] args, string configFileName, string defaultIp, int defaultPort)
            : base(args, configFileName, defaultIp, defaultPort)
        {
            try
            {
                poolStart = IpToUInt(ConfigIp("pool_start", "127.0.0.100"));
                poolEnd = IpToUInt(ConfigIp("pool_end", "127.0.0.150"));
                mask = ConfigIp("mask", "255.255.255.0");
                gateway = ConfigIp("gateway", "127.0.0.1");
                leaseSeconds = Config.ContainsKey("lease_seconds") ? int.Parse(Config["lease_seconds"]) : 3600;

                if (poolStart > poolEnd) throw new Exception("pool_start, pool_end değerinden büyük olamaz");
                if (leaseSeconds <= 0) throw new Exception("lease_seconds sıfırdan büyük olmalı");
            }
            catch (Exception e)
            {
                Console.WriteLine("HATA MESAJI: " + e.Message);
                Environment.Exit(1);
            }
        }

        private IPAddress ConfigIp(string key, string defaultValue)
        {
            return IPAddress.Parse(Config.ContainsKey(key) ? Config[key] : defaultValue);
        }

        protected override void StartService()
        {
            try
            {
                udp = new UdpClient(new IPEndPoint(IP, port));
            }
            catch (Exception e)
            {
                Console.WriteLine("DHCP başlatılamadı: " + e.Message);
                Environment.Exit(1);
            }

            var thread = new Thread(Listen);
            thread.IsBackground = true;
            thread.Start();

            Console.WriteLine("DHCP listening on UDP {0}:{1} (Pool: {2} - {3}, Lease: {4}s)",
                              IP, port, UIntToIp(poolStart), UIntToIp(poolEnd), leaseSeconds);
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
                    continue;
                }
                catch (Exception e)
                {
                    Console.WriteLine("DHCP alma hatası: " + e.Message);
                    continue;
                }

                try
                {
                    HandlePacket(data, sender);
                }
                catch (Exception e)
                {
                    Console.WriteLine("DHCP hata ({0}): {1}", sender, e.Message);
                }
            }
        }

        private void HandlePacket(byte[] data, IPEndPoint sender)
        {
            DhcpPacket req = DhcpPacket.Parse(data);
            if (req.Op != 1) return;                         // sadece istemci mesajları

            // "bu istek başka bir sunucuya mı?"
            IPAddress target = req.GetIp(DhcpPacket.OPT_SERVER_ID);
            if (target != null && !target.Equals(IP)) return;

            string mac = DhcpPacket.MacToString(req.Chaddr);
            DhcpPacket reply = null;

            lock (sync)
            {
                PurgeExpired();

                switch (req.MessageType)
                {
                    case DhcpPacket.DISCOVER: reply = HandleDiscover(req, mac); break;
                    case DhcpPacket.REQUEST: reply = HandleRequest(req, mac); break;
                    case DhcpPacket.RELEASE: HandleRelease(req, mac); break;
                    default:
                        Console.WriteLine("{0} from {1} -> ignored", DhcpPacket.TypeName(req.MessageType), mac);
                        break;
                }
            }

            if (reply != null)
            {
                byte[] bytes = reply.ToBytes();
                udp.Send(bytes, bytes.Length, sender);       // isteğin geldiği adrese cevap (unicast)
            }
        }

        private DhcpPacket HandleDiscover(DhcpPacket req, string mac)
        {
            IPAddress ip = ChooseIp(mac);
            if (ip == null)
            {
                Console.WriteLine("DHCPDISCOVER from {0} -> pool exhausted (no offer)", mac);
                return null;
            }

            Lease offer = new Lease();
            offer.Mac = mac;
            offer.Ip = ip;
            offer.Expires = DateTime.UtcNow.AddSeconds(OFFER_SECONDS);
            offers[mac] = offer;

            Console.WriteLine("DHCPDISCOVER from {0} -> DHCPOFFER {1}", mac, ip);
            return BuildReply(req, DhcpPacket.OFFER, ip);
        }

        private DhcpPacket HandleRequest(DhcpPacket req, string mac)
        {
            // istenen IP: ilk alımda seçenek 50, yenilemede istemcinin kendi IP'si (ciaddr)
            IPAddress requested = req.GetIp(DhcpPacket.OPT_REQUESTED_IP);
            if (requested == null && !req.Ciaddr.Equals(IPAddress.Any))
            {
                requested = req.Ciaddr;
            }

            Lease known;
            bool ok = false;
            if (requested != null)
            {
                if (leases.TryGetValue(mac, out known) && known.Ip.Equals(requested)) ok = true;         // yenileme
                else if (offers.TryGetValue(mac, out known) && known.Ip.Equals(requested)) ok = true;    // teklifi kabul
            }

            if (!ok)
            {
                Console.WriteLine("DHCPREQUEST from {0} -> DHCPNAK", mac);
                return BuildReply(req, DhcpPacket.NAK, IPAddress.Any);
            }

            Lease lease = new Lease();
            lease.Mac = mac;
            lease.Ip = requested;
            lease.Expires = DateTime.UtcNow.AddSeconds(leaseSeconds);
            leases[mac] = lease;
            offers.Remove(mac);

            Console.WriteLine("DHCPREQUEST from {0} -> DHCPACK {1} ({2}s)", mac, requested, leaseSeconds);
            return BuildReply(req, DhcpPacket.ACK, requested);
        }

        private void HandleRelease(DhcpPacket req, string mac)
        {
            Lease l;
            if (leases.TryGetValue(mac, out l) && l.Ip.Equals(req.Ciaddr))
            {
                leases.Remove(mac);
                Console.WriteLine("DHCPRELEASE from {0} -> released {1}", mac, l.Ip);
            }
            else
            {
                Console.WriteLine("DHCPRELEASE from {0} -> ignored (no matching lease)", mac);
            }
        }

        private DhcpPacket BuildReply(DhcpPacket req, byte type, IPAddress yiaddr)
        {
            var r = new DhcpPacket();
            r.Op = 2;                       // cevap
            r.Xid = req.Xid;                // isteğin işlem numarası aynen geri
            r.Flags = req.Flags;
            r.Yiaddr = yiaddr;              // "senin IP'n"
            r.Siaddr = IP;
            r.Chaddr = req.Chaddr;
            r.MessageType = type;
            r.SetIp(DhcpPacket.OPT_SERVER_ID, IP);

            if (type != DhcpPacket.NAK)
            {
                r.SetUInt(DhcpPacket.OPT_LEASE_TIME, (uint)leaseSeconds);
                r.SetIp(DhcpPacket.OPT_MASK, mask);
                r.SetIp(DhcpPacket.OPT_ROUTER, gateway);
            }
            return r;
        }

        // bu MAC'e verilecek IP: varsa eskisi, yoksa havuzdaki ilk boş adres
        private IPAddress ChooseIp(string mac)
        {
            Lease l;
            if (leases.TryGetValue(mac, out l)) return l.Ip;
            if (offers.TryGetValue(mac, out l)) return l.Ip;

            for (uint i = poolStart; i <= poolEnd; i++)
            {
                IPAddress candidate = UIntToIp(i);
                if (!IsTaken(candidate)) return candidate;
            }
            return null;
        }

        private bool IsTaken(IPAddress ip)
        {
            foreach (Lease l in leases.Values)
            {
                if (l.Ip.Equals(ip)) return true;
            }
            foreach (Lease o in offers.Values)
            {
                if (o.Ip.Equals(ip)) return true;
            }
            return false;
        }

        // süresi dolan kiralamaları ve tekliflerini havuza geri ver
        private void PurgeExpired()
        {
            DateTime now = DateTime.UtcNow;
            Purge(leases, now);
            Purge(offers, now);
        }

        private static void Purge(Dictionary<string, Lease> table, DateTime now)
        {
            var expired = new List<string>();
            foreach (KeyValuePair<string, Lease> kv in table)
            {
                if (kv.Value.Expires <= now) expired.Add(kv.Key);
            }
            foreach (string key in expired)
            {
                table.Remove(key);
            }
        }

        protected override string Execute(string line)
        {
            if (line == "show leases")
            {
                lock (sync)
                {
                    PurgeExpired();
                    if (leases.Count == 0) return "(no leases)";

                    var sb = new StringBuilder();
                    foreach (Lease l in leases.Values)
                    {
                        if (sb.Length > 0) sb.Append("\n");
                        sb.AppendFormat("{0} -> {1} (UTC exp: {2:HH:mm:ss})", l.Mac, l.Ip, l.Expires);
                    }
                    return sb.ToString();
                }
            }
            return base.Execute(line);
        }

        private static uint IpToUInt(IPAddress ip)
        {
            byte[] b = ip.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        private static IPAddress UIntToIp(uint v)
        {
            return new IPAddress(new byte[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v });
        }

        static void Main(string[] args)
        {
            var server = new DHCPServer(args, "DHCPServer.conf", "127.0.0.2", 67);
            server.StartService();
            server.Run();
        }
    }
}
