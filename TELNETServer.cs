using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace TELNETServer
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

    class TELNETServer : StaticHost
    {
        private const int IAC = 255;
        private const int DONT = 254;
        private const int DO = 253;
        private const int WONT = 252;
        private const int WILL = 251;
        private const int SB = 250;
        private const int SE = 240;
        private const int OPT_ECHO = 1;
        private const int OPT_SGA = 3;

        private TcpListener listener;
        private bool debug;

        private TELNETServer(string[] args, string configFileName, string defaultIp, int defaultPort)
            : base(args, configFileName, defaultIp, defaultPort)
        {
            debug = Config.ContainsKey("debug") &&
                    (Config["debug"] == "1" ||
                     string.Equals(Config["debug"], "true", StringComparison.OrdinalIgnoreCase));
        }

        protected override void StartService()
        {
            try
            {
                listener = new TcpListener(IP, port);
                listener.Start();
            }
            catch (Exception e)
            {
                Console.WriteLine("TELNET başlatılamadı: " + e.Message);
                Environment.Exit(1);
            }

            var thread = new Thread(Accept);
            thread.IsBackground = true;
            thread.Start();

            Console.WriteLine("TELNET listening on {0}:{1}", IP, port);
        }

        private void Accept()
        {
            while (true)
            {
                TcpClient customer = listener.AcceptTcpClient();
                var thread = new Thread(Care);
                thread.IsBackground = true;
                thread.Start(customer);
            }
        }

        private void Care(object obj)
        {
            TcpClient tcpClient = (TcpClient)obj;
            string client = "?";
            try
            {
                client = tcpClient.Client.RemoteEndPoint.ToString();
                Console.WriteLine("Accepted {0} on {1}:{2}", client, IP, port);

                using (tcpClient)
                using (NetworkStream stream = tcpClient.GetStream())
                {
                    bool echo = true;                    // yankı açık mı
                    var line = new StringBuilder();      // o an yazılmakta olan komut
                    bool lastWasCr = false;

                    // sunucu: "yankıyı ben yaparım, harf harf gönder"
                    SendBytes(stream, IAC, WILL, OPT_ECHO);
                    SendBytes(stream, IAC, WILL, OPT_SGA);
                    SendText(stream, PROMPT);

                    while (true)
                    {
                        int b = stream.ReadByte();
                        if (b == -1) break;              // karşı taraf kapattı

                        // ---- kontrol komutu mu? ----
                        if (b == IAC)
                        {
                            int cmd = stream.ReadByte();
                            if (cmd == -1) break;

                            if (cmd == WILL || cmd == WONT || cmd == DO || cmd == DONT)
                            {
                                int opt = stream.ReadByte();
                                if (opt == -1) break;
                                HandleNegotiation(stream, client, cmd, opt, ref echo);
                            }
                            else if (cmd == SB)
                            {
                                SkipSubnegotiation(stream);
                            }
                            continue;
                        }

                        // ---- Enter: CR LF ya da CR NUL gelir, ikinci byte'ı yok say ----
                        if (b == 10 && lastWasCr) { lastWasCr = false; continue; }
                        if (b == 0) { lastWasCr = false; continue; }
                        lastWasCr = (b == 13);

                        if (b == 13 || b == 10)
                        {
                            if (echo) SendText(stream, "\r\n");
                            string text = line.ToString().Trim();
                            line.Length = 0;
                            if (!HandleLine(stream, client, text)) break;   // false: bağlantı kapanacak
                        }
                        else if (b == 8 || b == 127)                         // Backspace
                        {
                            if (line.Length > 0)
                            {
                                line.Length--;
                                if (echo) SendText(stream, "\b \b");         // geri git, sil, geri git
                            }
                        }
                        else if (b >= 32 && b < 127)                         // yazdırılabilir ASCII
                        {
                            line.Append((char)b);
                            if (echo) SendText(stream, ((char)b).ToString());
                        }
                        // diğer byte'lar (Ctrl tuşları, Türkçe harfler) yok sayılır
                    }

                    Console.WriteLine("Closed {0}", client);
                }
            }
            catch (Exception e)
            {
                Console.WriteLine("TELNET hata ({0}): {1}", client, e.Message);
            }
        }

        // bir komut satırı tamamlandı; false dönerse bağlantı kapatılır
        private bool HandleLine(NetworkStream stream, string client, string text)
        {
            if (text.Length == 0)
            {
                SendText(stream, PROMPT);
                return true;
            }

            Console.WriteLine("[{0}] TELNET ({1}): {2}", IP, client, text);

            if (text == "exit" || text == "quit")
            {
                SendText(stream, "Bye\r\n");
                return false;
            }

            string response = Execute(text);    // show ip, echo ... Host'tan geliyor
            response = response.Replace("\r\n", "\n").Replace("\n", "\r\n");
            SendText(stream, response + "\r\n" + PROMPT);
            return true;
        }

        private void HandleNegotiation(NetworkStream stream, string client, int cmd, int opt, ref bool echo)
        {
            if (debug)
            {
                Console.WriteLine("[{0}] TELNET ({1}) negotiation: IAC {2} {3}",
                                  IP, client, CmdName(cmd), OptName(opt));
            }

            if (opt == OPT_ECHO)
            {
                if (cmd == DONT) echo = false;                     // istemci yankı istemiyor
                else if (cmd == DO) echo = true;                   // teklifimizi kabul etti
                else if (cmd == WILL) SendBytes(stream, IAC, DONT, opt);   // yankıyı biz yapıyoruz
                return;     // DO ECHO'ya cevap vermiyoruz: WILL ECHO'yu zaten yolladık, karşılıklı döngü olmasın
            }

            if (opt == OPT_SGA)
            {
                return;
            }

            // bilmediğimiz seçenekleri reddet
            if (cmd == DO) SendBytes(stream, IAC, WONT, opt);
            else if (cmd == WILL) SendBytes(stream, IAC, DONT, opt);
        }

        // IAC SB ... IAC SE arasını oku ve at
        private static void SkipSubnegotiation(NetworkStream stream)
        {
            int prev = 0;
            while (true)
            {
                int x = stream.ReadByte();
                if (x == -1 || (prev == IAC && x == SE)) return;
                prev = x;
            }
        }

        private static void SendBytes(NetworkStream s, params int[] values)
        {
            byte[] b = new byte[values.Length];
            for (int i = 0; i < values.Length; i++)
            {
                b[i] = (byte)values[i];
            }
            s.Write(b, 0, b.Length);
        }

        private static void SendText(NetworkStream s, string text)
        {
            byte[] b = Encoding.ASCII.GetBytes(text);
            s.Write(b, 0, b.Length);
        }

        private static string CmdName(int c)
        {
            switch (c)
            {
                case WILL: return "WILL";
                case WONT: return "WONT";
                case DO: return "DO";
                case DONT: return "DONT";
                default: return "CMD" + c;
            }
        }

        private static string OptName(int o)
        {
            switch (o)
            {
                case 1: return "ECHO";
                case 3: return "SGA";
                case 24: return "TTYPE";
                case 31: return "NAWS";
                default: return "OPT" + o;
            }
        }

        static void Main(string[] args)
        {
            var server = new TELNETServer(args, "TELNETServer.conf", "127.0.0.1", 23);
            server.StartService();
            server.Run();
        }
    }
}
