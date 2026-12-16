using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace LoggerHost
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

        public virtual void Run()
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
                    onCommand(line, "source=CONSOLE", "cmd=");
                    break;
                }
                if (line.Length > 0)
                {
                    string response = Execute(line);
                    Console.WriteLine(response);
                }
            }
        }

        protected virtual void onCommand(string line, string prefix, string source) { }

        protected virtual string Execute(string line)
        {
            if (line == "show ip")
            {
                onCommand(line, "source=CONSOLE", "cmd=");
                return string.Format("IP Adresi: {0}", IP);
            }
            if (line.StartsWith("echo "))
            {
                onCommand(line, "source=CONSOLE", "cmd=");
                return line.Substring(5);
            }
            onCommand(line, "source=CONSOLE", "cmd=");
            return string.Format("Bilinmeyen komut: {0}", line);
        }
    }

    class LoggerHost : Host
    {
        private UdpClient udpClient;
        private IPEndPoint target;

        private LoggerHost(string configFileName, IPAddress defaultIp, IPEndPoint defaultTarget)
        {
            IP = defaultIp;
            target = defaultTarget;

            var config = LoadFromConfig(configFileName);
            if (config.ContainsKey("ip"))
            {
                try
                {
                    IP = IPAddress.Parse(config["ip"]);

                }
                catch
                {
                    Console.WriteLine("Konfigürasyon dosyasındaki IP geçersiz: {0}, varsayılan IP kullanılacak: {1}", config["ip"], defaultIp);
                    IP = defaultIp;
                }
            }
            if (config.ContainsKey("logserver_ip") && config.ContainsKey("logserver_port"))
            {
                try
                {
                    string tempLogServerIp = config["logserver_ip"];
                    string tempLogServerPort = config["logserver_port"];

                    target = new IPEndPoint(IPAddress.Parse(tempLogServerIp), int.Parse(tempLogServerPort));
                }
                catch (Exception e)
                {
                    Console.WriteLine("Konfigürasyon dosyasındaki hedef IP veya port geçersiz: {0}", e.Message);
                    Console.WriteLine("Varsayılan hedef IP ve port kullanılacak: {0}:{1}", defaultTarget.Address, defaultTarget.Port);
                    target = defaultTarget;
                }
            }

            udpClient = new UdpClient(new IPEndPoint(IP, 0));
        }

        public override void Run()
        {
            onCommand("başlatılıyor....", string.Format("LoggerHost ({0})", IP), "");
            Console.WriteLine("LoggerHost başlatıldı. IP={0}, LogServer={1}:{2}", IP, target.Address, target.Port);
            base.Run();
            onCommand("kapatılıyor....", string.Format("LoggerHost ({0})", IP), "");
        }

        protected override void onCommand(string line, string source, string prefix)
        {
            Send(string.Join(" ", source, prefix + line));
        }

        private void Send(string message)
        {
            try
            {
                byte[] data = Encoding.UTF8.GetBytes(message);
                udpClient.Send(data, data.Length, target);

            }
            catch (Exception e)
            {
                Console.WriteLine("Mesaj gönderilemedi: {0}", e.Message);
            }
        }

        protected override string Execute(string line)
        {
            if (line.StartsWith("log "))
            {
                onCommand(line.Substring(4), "source=CONSOLE", "event=");
                return string.Format("Log gönderiliyor...: {0}", line.Substring(4));
            }
            return base.Execute(line);
        }

        static void Main(string[] args)
        {
            LoggerHost loggerHost = new LoggerHost("LoggerHost.conf", IPAddress.Parse("127.0.0.9"), new IPEndPoint(IPAddress.Parse("127.0.0.5"), 5514));
            loggerHost.Run();
        }
    }
}
