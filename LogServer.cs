using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace LogServer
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

        protected StaticHost(string[] args, string configFileName, string defaultIp)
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
            }
            catch (Exception e)
            {
                Console.WriteLine("HATA MESAJI: " + e.Message);
                Environment.Exit(1);
            }
        }

        protected abstract void StartService();
    }

    class LogServer : StaticHost
    {
        private Queue<string> logs = new Queue<string>();
        private int maxLogs;
        private int port;
        private readonly object logLock = new object();
        private UdpClient udp;

        private LogServer(string[] args, string configFileName, string defaultIp, int defaultMaxLogs, int defaultPort) : base(args, configFileName, defaultIp)
        {
            maxLogs = defaultMaxLogs;
            port = defaultPort;
            if (Config.ContainsKey("maxlogs"))
            {
                try
                {
                    maxLogs = int.Parse(Config["maxlogs"]);
                    //int.TryParse(Config["maxlogs"], out maxLogs);
                }
                catch (Exception e)
                {
                    Console.WriteLine("HATA MESAJI: " + e.Message);
                    Environment.Exit(1);
                }
            }

            if (Config.ContainsKey("port"))
            {
                try
                {
                    port = int.Parse(Config["port"]);
                    //int.TryParse(Config["port"], out port);
                }
                catch (Exception e)
                {
                    Console.WriteLine("HATA MESAJI: " + e.Message);
                    Environment.Exit(1);
                }
            }
        }

        protected override void StartService()
        {
            udp = new UdpClient(new IPEndPoint(IP, port));

            var thread = new Thread(Listen);
            thread.IsBackground = true;
            thread.Start();

            Console.WriteLine(string.Format("LogServer şu IP adresinde çalışıyor: {0}, UDP={1}", IP, port));
            Console.WriteLine("Logları görüntülemek için 'show logs' komutunu kullanın veya 'exit' veya 'quit' komutları ile çıkış yapın.");
        }
        protected override string Execute(string line)
        {
            if (line == "show logs")
            {
                lock (logLock)
                {
                    return string.Join("\n", logs);
                }
            }
            return base.Execute(line);
        }

        private void Listen()
        {
            while (true)
            {
                var reciver = new IPEndPoint(IPAddress.Any, 0);
                byte[] data = udp.Receive(ref reciver);
                string logMessage = Encoding.UTF8.GetString(data);

                string logEntry = string.Format("[{0:yyyy-MM-dd HH:mm:ss}] host={1} msg={2}", DateTime.Now, reciver.Address, logMessage);

                lock (logLock)
                {
                    if (logs.Count >= maxLogs)
                    {
                        logs.Dequeue();
                    }
                    logs.Enqueue(logEntry);
                }
                Console.WriteLine(logEntry);
                Console.Write(PROMPT);
            }
        }

        static void Main(string[] args)
        {
            var logServer = new LogServer(args, "LogServer.conf", "127.0.0.5", 100, 5514);
            logServer.StartService();
            logServer.Run();
        }
    }
}

