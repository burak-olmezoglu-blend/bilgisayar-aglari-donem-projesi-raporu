using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace HTTPServer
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

    class HTTPServer : StaticHost
    {

        private TcpListener tcpListener;
        private string rootDir;
        private string indexFile = "index.html";

        private HTTPServer(string[] args, string configFileName, string defaultIp, int defaultPort) : base(args, configFileName, defaultIp, defaultPort)
        {
            string root = "www";
            if (Config.ContainsKey("root")) root = Config["root"];
            if (Config.ContainsKey("index")) indexFile = Config["index"];

            // exe'nin yanındaki klasörün tam yolu, sonundaki \ işareti olmadan
            rootDir = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, root))
                          .TrimEnd(Path.DirectorySeparatorChar);
        }

        protected override void StartService()
        {
            tcpListener = new TcpListener(IP, port);
            tcpListener.Start();

            var thread = new Thread(Accept);
            thread.IsBackground = true;
            thread.Start();

            Console.WriteLine("HTTP Hizmeti başlandı. İlgili istekler dinleniyor");
        }

        private void Accept()
        {
            while (true)
            {
                TcpClient customer = tcpListener.AcceptTcpClient();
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
                using (tcpClient)
                using (NetworkStream netStream = tcpClient.GetStream())
                {
                    netStream.ReadTimeout = 5000;   // 5 sn sessiz kalan bağlantıyı bırak
                    var reader = new StreamReader(netStream, Encoding.ASCII);

                    // 1) istek satırı: "GET /logo.jpg HTTP/1.1"
                    string request = reader.ReadLine();
                    if (request == null) return;   // hiçbir şey yollamadan kapattı

                    string[] parts = request.Split(' ');
                    bool valid = parts.Length == 3
                        && (parts[0] == "GET" || parts[0] == "HEAD")
                        && parts[1].StartsWith("/")
                        && parts[2].StartsWith("HTTP/");

                    // 2) kural dışıysa hemen 400
                    if (!valid)
                    {
                        Respond(netStream, client, "(bad request)", 400, "Bad Request",
                                "text/html; charset=utf-8", ErrorBody(400, "Bad Request"), true);
                        return;
                    }

                    // 3) başlıkları boş satıra kadar oku (kullanmıyoruz, sadece tüketiyoruz)
                    string line;
                    while (!string.IsNullOrEmpty(line = reader.ReadLine())) { }

                    bool sendBody = parts[0] == "GET";   // HEAD'de gövde gönderilmez
                    string what = parts[0] + " " + parts[1];

                    // 4) dosyayı bul
                    string filePath = ResolvePath(parts[1]);
                    if (filePath == null)
                    {
                        Respond(netStream, client, what, 404, "Not Found",
                                "text/html; charset=utf-8", ErrorBody(404, "Not Found"), sendBody);
                        return;
                    }

                    // 5) 200 OK
                    byte[] content = File.ReadAllBytes(filePath);
                    Respond(netStream, client, what, 200, "OK", GetContentType(filePath), content, sendBody);
                }
            }
            catch (Exception e)
            {
                Console.WriteLine("HTTP hata ({0}): {1}", client, e.Message);
            }
        }

        // "/logo.jpg" -> root içindeki gerçek dosya yolu; yoksa ya da root dışındaysa null
        private string ResolvePath(string target)
        {
            int q = target.IndexOfAny(new[] { '?', '#' });
            if (q >= 0) target = target.Substring(0, q);   // ?a=1 kısmını at
            target = Uri.UnescapeDataString(target);        // %20 -> boşluk

            if (target == "/") target = "/" + indexFile;

            try
            {
                string relative = target.TrimStart('/').Replace('/', Path.DirectorySeparatorChar);
                string full = Path.GetFullPath(Path.Combine(rootDir, relative));

                // ../ ile root'un dışına çıkmayı engelle
                if (!full.StartsWith(rootDir + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                    return null;

                return File.Exists(full) ? full : null;
            }
            catch (Exception)
            {
                return null;   // geçersiz karakter vb.
            }
        }

        private void Respond(NetworkStream stream, string client, string what, int code, string reason,
                             string contentType, byte[] body, bool sendBody)
        {
            string header = "HTTP/1.1 " + code + " " + reason + "\r\n" +
                            "Content-Type: " + contentType + "\r\n" +
                            "Content-Length: " + body.Length + "\r\n" +
                            "Connection: close\r\n\r\n";
            byte[] headerBytes = Encoding.ASCII.GetBytes(header);

            stream.Write(headerBytes, 0, headerBytes.Length);
            if (sendBody && body.Length > 0)
            {
                stream.Write(body, 0, body.Length);
            }

            Console.WriteLine("HTTP {0} from {1} -> {2}{3}", what, client, code,
                              code == 200 ? " (" + body.Length + " bytes)" : "");
        }

        private static byte[] ErrorBody(int code, string reason)
        {
            return Encoding.UTF8.GetBytes("<html><body><h1>" + code + " " + reason + "</h1></body></html>");
        }

        private static string GetContentType(string path)
        {
            switch (Path.GetExtension(path).ToLowerInvariant())
            {
                case ".html":
                case ".htm": return "text/html; charset=utf-8";
                case ".css": return "text/css";
                case ".js": return "application/javascript";
                case ".txt": return "text/plain; charset=utf-8";
                case ".jpg":
                case ".jpeg": return "image/jpeg";
                case ".png": return "image/png";
                case ".gif": return "image/gif";
                case ".ico": return "image/x-icon";
                default: return "application/octet-stream";
            }
        }


        static void Main(string[] args)
        {
            var httpServer = new HTTPServer(args, "HTTPServer.conf", "127.0.0.4", 80);
            httpServer.StartService();
            httpServer.Run();
        }
    }
}
