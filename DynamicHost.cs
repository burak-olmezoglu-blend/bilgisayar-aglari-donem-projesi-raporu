using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;

namespace DynamicHost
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

    class DynamicHost : Host
    {
        private const int TIMEOUT_MS = 3000;     // cevap için bekleme süresi

        private byte[] mac = new byte[6];
        private IPEndPoint server;
        private UdpClient udp;

        private IPAddress serverId = IPAddress.Any;
        private IPAddress mask = IPAddress.Any;
        private IPAddress gateway = IPAddress.Any;
        private DateTime leaseExpires;

        private DynamicHost(string[] args)
        {
            IP = IPAddress.Any;                  // 0.0.0.0: henüz IP yok

            IPAddress serverIp = IPAddress.Parse("127.0.0.2");   // varsayılan DHCP sunucusu
            int serverPort = 67;

            try
            {
                if (args.Length > 0)
                {
                    if (!DhcpPacket.TryParseMac(args[0], out mac))
                    {
                        throw new FormatException("Geçersiz MAC adresi: " + args[0]);
                    }
                }
                else
                {
                    // rastgele MAC: ilk byte'ta "yerel olarak atanmış, tekil" bitleri
                    Array.Copy(Guid.NewGuid().ToByteArray(), mac, 6);
                    mac[0] = (byte)((mac[0] & 0xFE) | 0x02);
                }

                if (args.Length > 1)
                {
                    serverIp = IPAddress.Parse(args[1]);
                }
            }
            catch (Exception e)
            {
                Console.WriteLine("HATA MESAJI: " + e.Message);
                Environment.Exit(1);
            }

            server = new IPEndPoint(serverIp, serverPort);
            udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            udp.Client.ReceiveTimeout = TIMEOUT_MS;

            Console.WriteLine("DynamicHost MAC={0}, DHCP sunucusu={1}", DhcpPacket.MacToString(mac), server);
        }

        protected override string Execute(string line)
        {
            CheckExpiry();

            try
            {
                if (line == "dhcp") return Acquire();
                if (line == "dhcp renew") return Renew();
                if (line == "dhcp release") return Release();
            }
            catch (SocketException)
            {
                return "DHCP sunucusundan cevap gelmedi (" + server + ")";
            }
            return base.Execute(line);
        }

        // DISCOVER -> OFFER -> REQUEST -> ACK
        private string Acquire()
        {
            if (!IP.Equals(IPAddress.Any))
            {
                return "Zaten bir IP var: " + IP + " ('dhcp renew' ya da 'dhcp release' kullanın)";
            }

            uint xid = NewXid();

            DhcpPacket discover = NewPacket(DhcpPacket.DISCOVER, xid);
            discover.Options[DhcpPacket.OPT_PARAM_LIST] = new byte[] { 1, 3, 51, 54 };   // mask, router, lease, server id istiyorum
            Send(discover);

            DhcpPacket offer = WaitFor(xid);
            if (offer == null) return "Geçerli bir DHCPOFFER alınamadı";
            if (offer.MessageType != DhcpPacket.OFFER) return "Beklenmeyen cevap: " + DhcpPacket.TypeName(offer.MessageType);

            DhcpPacket request = NewPacket(DhcpPacket.REQUEST, xid);
            request.SetIp(DhcpPacket.OPT_REQUESTED_IP, offer.Yiaddr);          // "teklif ettiğin IP'yi istiyorum"
            IPAddress sid = offer.GetIp(DhcpPacket.OPT_SERVER_ID);
            if (sid != null) request.SetIp(DhcpPacket.OPT_SERVER_ID, sid);     // "senin teklifini kabul ediyorum"
            Send(request);

            DhcpPacket ack = WaitFor(xid);
            if (ack == null) return "DHCPACK alınamadı";
            if (ack.MessageType == DhcpPacket.NAK) return "DHCPNAK: sunucu isteği reddetti";
            if (ack.MessageType != DhcpPacket.ACK) return "Beklenmeyen cevap: " + DhcpPacket.TypeName(ack.MessageType);

            IP = ack.Yiaddr;
            serverId = ack.GetIp(DhcpPacket.OPT_SERVER_ID) ?? server.Address;
            mask = ack.GetIp(DhcpPacket.OPT_MASK) ?? IPAddress.Any;
            gateway = ack.GetIp(DhcpPacket.OPT_ROUTER) ?? IPAddress.Any;
            leaseExpires = DateTime.UtcNow.AddSeconds(ack.GetUInt(DhcpPacket.OPT_LEASE_TIME, 0));

            return string.Format("Assigned IP: {0} / Mask: {1} / GW: {2}", IP, mask, gateway);
        }

        // REQUEST (ciaddr = mevcut IP) -> ACK
        private string Renew()
        {
            if (IP.Equals(IPAddress.Any)) return "Yenilenecek IP yok, önce 'dhcp' çalıştırın";

            uint xid = NewXid();
            DhcpPacket request = NewPacket(DhcpPacket.REQUEST, xid);
            request.Ciaddr = IP;
            Send(request);

            DhcpPacket ack = WaitFor(xid);
            if (ack == null) return "DHCPACK alınamadı";
            if (ack.MessageType == DhcpPacket.NAK)
            {
                IP = IPAddress.Any;
                return "DHCPNAK: kiralama geçersiz, IP bırakıldı (yeniden 'dhcp' çalıştırın)";
            }

            leaseExpires = DateTime.UtcNow.AddSeconds(ack.GetUInt(DhcpPacket.OPT_LEASE_TIME, 0));
            return string.Format("Renewed: {0} (UTC exp: {1:HH:mm:ss})", IP, leaseExpires);
        }

        // RELEASE: cevap beklenmez
        private string Release()
        {
            if (IP.Equals(IPAddress.Any)) return "Bırakılacak IP yok";

            DhcpPacket release = NewPacket(DhcpPacket.RELEASE, NewXid());
            release.Ciaddr = IP;
            release.SetIp(DhcpPacket.OPT_SERVER_ID, serverId);
            Send(release);

            string old = IP.ToString();
            IP = IPAddress.Any;
            mask = IPAddress.Any;
            gateway = IPAddress.Any;
            return "Released: " + old;
        }

        private void CheckExpiry()
        {
            if (!IP.Equals(IPAddress.Any) && DateTime.UtcNow >= leaseExpires)
            {
                Console.WriteLine("Kiralama süresi doldu, IP bırakıldı: " + IP);
                IP = IPAddress.Any;
            }
        }

        private DhcpPacket NewPacket(byte type, uint xid)
        {
            var p = new DhcpPacket();
            p.Op = 1;                // istek
            p.Xid = xid;
            p.Chaddr = mac;
            p.MessageType = type;
            return p;
        }

        private void Send(DhcpPacket p)
        {
            byte[] bytes = p.ToBytes();
            udp.Send(bytes, bytes.Length, server);       // broadcast yerine doğrudan sunucuya
        }

        // aynı işlem numaralı (xid) ve bu MAC'e ait cevabı bekle
        private DhcpPacket WaitFor(uint xid)
        {
            for (int i = 0; i < 5; i++)
            {
                IPEndPoint from = new IPEndPoint(IPAddress.Any, 0);
                byte[] data = udp.Receive(ref from);     // zaman aşımında SocketException

                DhcpPacket p;
                try
                {
                    p = DhcpPacket.Parse(data);
                }
                catch (Exception)
                {
                    continue;
                }

                if (p.Op == 2 && p.Xid == xid && DhcpPacket.MacToString(p.Chaddr) == DhcpPacket.MacToString(mac))
                {
                    return p;
                }
            }
            return null;
        }

        private static uint NewXid()
        {
            return BitConverter.ToUInt32(Guid.NewGuid().ToByteArray(), 0);
        }

        static void Main(string[] args)
        {
            var host = new DynamicHost(args);
            host.Run();
        }
    }
}
