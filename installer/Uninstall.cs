using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Security.Principal;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("Uninstall Max Ip Finder")]
[assembly: AssemblyDescription("Uninstaller for Max Ip Finder")]
[assembly: AssemblyCompany("Max Engineering Tools")]
[assembly: AssemblyProduct("Max Ip Finder")]
[assembly: AssemblyCopyright("Copyright (c) 2026 Max Engineering Tools")]
[assembly: AssemblyVersion("1.2.0.0")]
[assembly: AssemblyFileVersion("1.2.0.0")]

namespace MaxIpFinderUninstaller
{
    static class Program
    {
        private const string UninstallRegKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\MaxIpFinder";
        private const string AppName = "Max Ip Finder";

        [STAThread]
        static int Main(string[] args)
        {
            bool silent = false;
            bool removeData = false;
            foreach (string raw in args)
            {
                string a = raw.Trim();
                if (a.Equals("/S", StringComparison.OrdinalIgnoreCase) || a.Equals("--silent", StringComparison.OrdinalIgnoreCase))
                    silent = true;
                else if (a.Equals("/REMOVE-DATA", StringComparison.OrdinalIgnoreCase))
                    removeData = true;
            }

            string installDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\', '/');
            Dictionary<string, string> manifest = ReadManifest(Path.Combine(installDir, "install_manifest.txt"));
            string scope = manifest.ContainsKey("scope") ? manifest["scope"] : "user";
            string startLnk = manifest.ContainsKey("start_shortcut") ? manifest["start_shortcut"] : "";
            string deskLnk = manifest.ContainsKey("desktop_shortcut") ? manifest["desktop_shortcut"] : "";

            if (!silent)
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                using (UninstallForm form = new UninstallForm(installDir))
                {
                    if (form.ShowDialog() != DialogResult.OK)
                        return 0;
                    removeData = form.RemoveUserData;
                }
            }

            if (scope == "machine" && !IsAdmin())
            {
                if (silent) return 5;
                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo
                    {
                        FileName = Assembly.GetExecutingAssembly().Location,
                        Arguments = removeData ? "/REMOVE-DATA" : "",
                        Verb = "runas",
                        UseShellExecute = true
                    };
                    Process.Start(psi);
                    return 0;
                }
                catch
                {
                    return 1;
                }
            }

            // Close running app cleanly
            try
            {
                foreach (Process p in Process.GetProcessesByName("Max Ip Finder"))
                {
                    try
                    {
                        p.CloseMainWindow();
                        if (!p.WaitForExit(1800))
                            p.Kill();
                    }
                    catch { }
                }
            }
            catch { }

            // Delete shortcuts recorded by Setup
            DeleteFileSafe(startLnk);
            DeleteFileSafe(deskLnk);

            // Remove Uninstall registry key
            try
            {
                RegistryKey hive = scope == "machine" ? Registry.LocalMachine : Registry.CurrentUser;
                hive.DeleteSubKeyTree(UninstallRegKey, false);
            }
            catch { }

            // Optionally remove %LOCALAPPDATA%\Max Ip Finder
            if (removeData)
            {
                try
                {
                    string dataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), AppName);
                    if (Directory.Exists(dataDir))
                        Directory.Delete(dataDir, true);
                }
                catch { }
            }

            // Remove files we can delete now, then schedule folder cleanup after process exits
            try
            {
                string selfPath = Path.GetFullPath(Assembly.GetExecutingAssembly().Location);
                foreach (string file in Directory.GetFiles(installDir, "*", SearchOption.AllDirectories))
                {
                    try
                    {
                        if (Path.GetFullPath(file).Equals(selfPath, StringComparison.OrdinalIgnoreCase))
                            continue;
                        File.SetAttributes(file, FileAttributes.Normal);
                        File.Delete(file);
                    }
                    catch { }
                }
                foreach (string sub in Directory.GetDirectories(installDir))
                {
                    try { Directory.Delete(sub, true); } catch { }
                }
            }
            catch { }

            // Schedule self-delete of installDir if valid app folder
            if (LooksSafeInstallDir(installDir))
            {
                try
                {
                    ProcessStartInfo cmd = new ProcessStartInfo
                    {
                        FileName = "cmd.exe",
                        Arguments = "/c ping -n 2 127.0.0.1 >nul & rmdir /s /q \"" + installDir + "\"",
                        WindowStyle = ProcessWindowStyle.Hidden,
                        CreateNoWindow = true,
                        UseShellExecute = false
                    };
                    Process.Start(cmd);
                }
                catch { }
            }

            if (!silent)
            {
                MessageBox.Show(
                    "Max Ip Finder has been uninstalled.",
                    "Max Ip Finder Uninstall",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information
                );
            }
            return 0;
        }

        private static bool LooksSafeInstallDir(string dir)
        {
            if (string.IsNullOrWhiteSpace(dir)) return false;
            string full = Path.GetFullPath(dir).TrimEnd('\\');
            if (full.Length < 10) return false;
            return full.IndexOf("Max Ip Finder", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static Dictionary<string, string> ReadManifest(string path)
        {
            Dictionary<string, string> map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (!File.Exists(path)) return map;
            try
            {
                foreach (string line in File.ReadAllLines(path))
                {
                    int idx = line.IndexOf('=');
                    if (idx > 0)
                        map[line.Substring(0, idx).Trim()] = line.Substring(idx + 1).Trim();
                }
            }
            catch { }
            return map;
        }

        private static void DeleteFileSafe(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return;
            try { if (File.Exists(path)) File.Delete(path); } catch { }
        }

        private static bool IsAdmin()
        {
            try
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                {
                    return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch { return false; }
        }
    }

    sealed class UninstallForm : Form
    {
        private readonly CheckBox _chkData;
        public bool RemoveUserData { get { return _chkData.Checked; } }

        public UninstallForm(string installDir)
        {
            Text = "Uninstall Max Ip Finder";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Segoe UI", 9.5f, FontStyle.Regular);
            AutoScaleDimensions = new SizeF(96F, 96F);
            AutoScaleMode = AutoScaleMode.Dpi;
            ClientSize = new Size(440, 210);
            BackColor = Color.White;

            try
            {
                string ico = Path.Combine(installDir, "max_ip_finder.ico");
                if (File.Exists(ico)) Icon = new Icon(ico);
                else Icon = Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location);
            }
            catch { }

            Label title = new Label
            {
                Text = "Remove Max Ip Finder?",
                Font = new Font("Segoe UI", 13f, FontStyle.Bold),
                ForeColor = Color.FromArgb(17, 24, 39),
                Location = new Point(22, 20),
                AutoSize = true
            };

            Label desc = new Label
            {
                Text = "This will remove the application files and shortcuts from:\n" + installDir,
                ForeColor = Color.FromArgb(75, 85, 99),
                Location = new Point(22, 54),
                Size = new Size(396, 46)
            };

            _chkData = new CheckBox
            {
                Text = "Also delete saved device notes and custom OUI settings",
                ForeColor = Color.FromArgb(55, 65, 81),
                Location = new Point(24, 110),
                Size = new Size(390, 24),
                Checked = false
            };

            Panel footer = new Panel
            {
                Dock = DockStyle.Bottom,
                Height = 56,
                BackColor = Color.FromArgb(243, 244, 246)
            };
            footer.Paint += (s, e) =>
            {
                using (Pen p = new Pen(Color.FromArgb(220, 223, 229)))
                    e.Graphics.DrawLine(p, 0, 0, footer.Width, 0);
            };

            Button btnCancel = new Button
            {
                Text = "Cancel",
                DialogResult = DialogResult.Cancel,
                Size = new Size(92, 30),
                Location = new Point(226, 13),
                FlatStyle = FlatStyle.System
            };

            Button btnRemove = new Button
            {
                Text = "Uninstall",
                DialogResult = DialogResult.OK,
                Size = new Size(96, 30),
                Location = new Point(326, 13),
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.FromArgb(190, 18, 60),
                ForeColor = Color.White
            };
            btnRemove.FlatAppearance.BorderSize = 0;

            footer.Controls.Add(btnCancel);
            footer.Controls.Add(btnRemove);

            Controls.Add(title);
            Controls.Add(desc);
            Controls.Add(_chkData);
            Controls.Add(footer);

            AcceptButton = btnRemove;
            CancelButton = btnCancel;
        }
    }
}
