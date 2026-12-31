using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("Max Ip Finder Setup")]
[assembly: AssemblyDescription("Installer for Max Ip Finder - Industrial PLC, Drive, HMI & DCS IP Finder")]
[assembly: AssemblyCompany("Max Engineering Tools")]
[assembly: AssemblyProduct("Max Ip Finder")]
[assembly: AssemblyCopyright("Copyright (c) 2026 Max Engineering Tools")]
[assembly: AssemblyVersion("1.1.0.0")]
[assembly: AssemblyFileVersion("1.1.0.0")]

namespace MaxIpFinderSetup
{
    static class Program
    {
        public const string AppName = "Max Ip Finder";
        public const string AppVersion = "1.1.0";
        public const string Publisher = "Max Engineering Tools";
        public const string UninstallRegKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\MaxIpFinder";
        public const string AppExeName = "Max Ip Finder.exe";
        public const string UninstallExeName = "Uninstall Max Ip Finder.exe";

        [STAThread]
        static int Main(string[] args)
        {
            bool silent = false;
            bool allUsers = false;
            bool noShortcuts = false;
            bool noLaunch = false;
            string customDir = "";

            foreach (string raw in args)
            {
                string a = raw.Trim();
                if (a.Equals("/S", StringComparison.OrdinalIgnoreCase) || a.Equals("--silent", StringComparison.OrdinalIgnoreCase))
                    silent = true;
                else if (a.Equals("/ALLUSERS", StringComparison.OrdinalIgnoreCase) || a.Equals("--all-users", StringComparison.OrdinalIgnoreCase))
                    allUsers = true;
                else if (a.Equals("/NO-SHORTCUTS", StringComparison.OrdinalIgnoreCase))
                    noShortcuts = true;
                else if (a.Equals("/NO-LAUNCH", StringComparison.OrdinalIgnoreCase))
                    noLaunch = true;
                else if (a.StartsWith("/DIR=", StringComparison.OrdinalIgnoreCase))
                    customDir = a.Substring(5).Trim().Trim('"');
            }

            if (silent)
            {
                if (allUsers && !IsAdmin()) return 5;
                string dir = !string.IsNullOrEmpty(customDir) ? customDir : DefaultInstallDir(allUsers);
                try
                {
                    InstallerEngine.Install(dir, allUsers, !noShortcuts, !noShortcuts, (pct, msg) => { });
                    if (!noLaunch) LaunchInstalledApp(dir);
                    return 0;
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine(ex.Message);
                    return 1;
                }
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new SetupWizard(allUsers, customDir));
            return 0;
        }

        public static string DefaultInstallDir(bool allUsers)
        {
            if (allUsers)
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), AppName);
            string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            return Path.Combine(localApp, "Programs", AppName);
        }

        public static bool IsAdmin()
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

        public static void LaunchInstalledApp(string installDir)
        {
            string exe = Path.Combine(installDir, AppExeName);
            if (!File.Exists(exe)) return;
            try
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = exe,
                    WorkingDirectory = installDir,
                    UseShellExecute = true
                });
            }
            catch { }
        }
    }

    static class InstallerEngine
    {
        public static void Install(
            string installDir,
            bool allUsers,
            bool createStartMenu,
            bool createDesktop,
            Action<int, string> report)
        {
            if (string.IsNullOrWhiteSpace(installDir))
                throw new InvalidOperationException("Please choose a valid destination folder.");

            string fullTarget = Path.GetFullPath(installDir);
            report(5, "Checking running instances...");
            CloseRunningApp();

            Directory.CreateDirectory(fullTarget);

            // Extract embedded payload.zip safely
            report(12, "Extracting application files...");
            Assembly asm = Assembly.GetExecutingAssembly();
            using (Stream resStream = asm.GetManifestResourceStream("payload.zip"))
            {
                if (resStream == null)
                    throw new InvalidOperationException("Embedded payload.zip resource is missing.");

                using (ZipArchive archive = new ZipArchive(resStream, ZipArchiveMode.Read))
                {
                    int total = Math.Max(1, archive.Entries.Count);
                    int done = 0;
                    string prefix = fullTarget.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;

                    foreach (ZipArchiveEntry entry in archive.Entries)
                    {
                        string relPath = entry.FullName.Replace('/', Path.DirectorySeparatorChar);
                        if (string.IsNullOrEmpty(relPath)) continue;

                        string destPath = Path.GetFullPath(Path.Combine(fullTarget, relPath));
                        if (!destPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
                            !destPath.Equals(fullTarget, StringComparison.OrdinalIgnoreCase))
                        {
                            throw new InvalidOperationException("Blocked unsafe archive entry: " + entry.FullName);
                        }

                        if (entry.FullName.EndsWith("/") || entry.FullName.EndsWith("\\"))
                        {
                            Directory.CreateDirectory(destPath);
                        }
                        else
                        {
                            string parent = Path.GetDirectoryName(destPath);
                            if (!string.IsNullOrEmpty(parent))
                                Directory.CreateDirectory(parent);
                            entry.ExtractToFile(destPath, true);
                        }

                        done++;
                        if (done == 1 || done == total || done % 8 == 0)
                        {
                            int pct = 12 + (int)(72.0 * done / total);
                            string label = Path.GetFileName(destPath);
                            report(pct, "Installing " + (string.IsNullOrEmpty(label) ? "files..." : label));
                        }
                    }
                }
            }

            // Write embedded Uninstaller and icon
            report(87, "Installing uninstaller...");
            WriteResourceToFile("Uninstall.exe", Path.Combine(fullTarget, Program.UninstallExeName));
            WriteResourceToFile("app.ico", Path.Combine(fullTarget, "max_ip_finder.ico"));

            // Create shortcuts
            report(92, "Creating shortcuts...");
            string exePath = Path.Combine(fullTarget, Program.AppExeName);
            string icoPath = Path.Combine(fullTarget, "max_ip_finder.ico");
            string startLnk = "";
            string deskLnk = "";

            if (createStartMenu)
            {
                string programsDir = allUsers
                    ? Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms)
                    : Environment.GetFolderPath(Environment.SpecialFolder.Programs);
                startLnk = Path.Combine(programsDir, Program.AppName + ".lnk");
                CreateShortcut(startLnk, exePath, fullTarget, icoPath, "Industrial PLC, Drive, HMI & DCS IP Finder");
            }

            if (createDesktop)
            {
                string desktopDir = allUsers
                    ? Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory)
                    : Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                deskLnk = Path.Combine(desktopDir, Program.AppName + ".lnk");
                CreateShortcut(deskLnk, exePath, fullTarget, icoPath, "Industrial PLC, Drive, HMI & DCS IP Finder");
            }

            // Save manifest so Uninstaller removes exactly what Setup created
            string manifestPath = Path.Combine(fullTarget, "install_manifest.txt");
            File.WriteAllLines(manifestPath, new[]
            {
                "scope=" + (allUsers ? "machine" : "user"),
                "install_dir=" + fullTarget,
                "start_shortcut=" + startLnk,
                "desktop_shortcut=" + deskLnk,
                "version=" + Program.AppVersion
            });

            // Register in Windows Add/Remove Programs
            report(96, "Registering with Windows...");
            int sizeKb = ComputeSizeKb(fullTarget);
            RegistryKey hive = allUsers ? Registry.LocalMachine : Registry.CurrentUser;
            using (RegistryKey key = hive.CreateSubKey(Program.UninstallRegKey))
            {
                if (key != null)
                {
                    key.SetValue("DisplayName", Program.AppName, RegistryValueKind.String);
                    key.SetValue("DisplayVersion", Program.AppVersion, RegistryValueKind.String);
                    key.SetValue("Publisher", Program.Publisher, RegistryValueKind.String);
                    key.SetValue("DisplayIcon", exePath + ",0", RegistryValueKind.String);
                    key.SetValue("InstallLocation", fullTarget, RegistryValueKind.String);
                    key.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd"), RegistryValueKind.String);
                    key.SetValue("URLInfoAbout", "https://github.com/maheshmaximusmax/Max-Ip-Finder", RegistryValueKind.String);
                    key.SetValue("HelpLink", "https://github.com/maheshmaximusmax/Max-Ip-Finder/issues", RegistryValueKind.String);
                    key.SetValue("URLUpdateInfo", "https://github.com/maheshmaximusmax/Max-Ip-Finder/releases/latest", RegistryValueKind.String);
                    key.SetValue("MajorVersion", 1, RegistryValueKind.DWord);
                    key.SetValue("MinorVersion", 1, RegistryValueKind.DWord);
                    key.SetValue("UninstallString", "\"" + Path.Combine(fullTarget, Program.UninstallExeName) + "\"", RegistryValueKind.String);
                    key.SetValue("QuietUninstallString", "\"" + Path.Combine(fullTarget, Program.UninstallExeName) + "\" /S", RegistryValueKind.String);
                    key.SetValue("EstimatedSize", sizeKb, RegistryValueKind.DWord);
                    key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                    key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                }
            }

            report(100, "Installation complete.");
        }

        private static void WriteResourceToFile(string resourceName, string targetPath)
        {
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(resourceName))
            {
                if (s == null) return;
                using (FileStream fs = new FileStream(targetPath, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    s.CopyTo(fs);
                }
            }
        }

        private static void CloseRunningApp()
        {
            try
            {
                foreach (Process p in Process.GetProcessesByName("Max Ip Finder"))
                {
                    try
                    {
                        p.CloseMainWindow();
                        if (!p.WaitForExit(1500))
                            p.Kill();
                    }
                    catch { }
                }
            }
            catch { }
        }

        private static int ComputeSizeKb(string dir)
        {
            long bytes = 0;
            try
            {
                foreach (string f in Directory.GetFiles(dir, "*", SearchOption.AllDirectories))
                {
                    try { bytes += new FileInfo(f).Length; } catch { }
                }
            }
            catch { }
            return (int)Math.Max(1, bytes / 1024L);
        }

        private static void CreateShortcut(string lnkPath, string targetPath, string workingDir, string iconPath, string description)
        {
            Type shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType == null) return;
            object shell = Activator.CreateInstance(shellType);
            try
            {
                object shortcut = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { lnkPath });
                Type scType = shortcut.GetType();
                scType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, shortcut, new object[] { targetPath });
                scType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, shortcut, new object[] { workingDir });
                scType.InvokeMember("IconLocation", BindingFlags.SetProperty, null, shortcut, new object[] { iconPath + ",0" });
                scType.InvokeMember("Description", BindingFlags.SetProperty, null, shortcut, new object[] { description });
                scType.InvokeMember("Save", BindingFlags.InvokeMethod, null, shortcut, null);
                Marshal.FinalReleaseComObject(shortcut);
            }
            finally
            {
                Marshal.FinalReleaseComObject(shell);
            }
        }
    }

    sealed class SetupWizard : Form
    {
        private readonly Color _accent = Color.FromArgb(13, 138, 135);
        private readonly Color _ink = Color.FromArgb(17, 24, 39);
        private readonly Color _muted = Color.FromArgb(95, 106, 122);
        private readonly Color _line = Color.FromArgb(220, 224, 230);
        private readonly Color _surface = Color.FromArgb(245, 246, 248);

        private Panel _pageOptions;
        private Panel _pageProgress;
        private Panel _pageDone;

        private RadioButton _rbUser;
        private RadioButton _rbAll;
        private TextBox _txtDir;
        private CheckBox _chkStart;
        private CheckBox _chkDesktop;
        private CheckBox _chkLaunchFinish;
        private ProgressBar _progress;
        private Label _lblStatus;
        private Label _lblDonePath;

        private Button _btnPrimary;
        private Button _btnSecondary;

        private int _step = 0; // 0 = options, 1 = installing, 2 = done
        private string _installedDir = "";
        private bool _updatingDirAuto = false;

        public SetupWizard(bool initialAllUsers, string initialDir)
        {
            Text = Program.AppName + " Setup";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = true;
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Segoe UI", 9.25f, FontStyle.Regular);
            AutoScaleDimensions = new SizeF(96F, 96F);
            AutoScaleMode = AutoScaleMode.Dpi;
            ClientSize = new Size(560, 428);
            BackColor = Color.White;

            LoadIcon();
            BuildChrome();
            BuildOptionsPage(initialAllUsers, initialDir);
            BuildProgressPage();
            BuildDonePage();

            ShowStep(0);
        }

        private void LoadIcon()
        {
            try
            {
                using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("app.ico"))
                {
                    if (s != null) Icon = new Icon(s);
                }
            }
            catch { }
        }

        private Image LoadLogo()
        {
            try
            {
                using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("logo.png"))
                {
                    if (s != null) return Image.FromStream(s);
                }
            }
            catch { }
            return null;
        }

        private void BuildChrome()
        {
            // Header band
            Panel header = new Panel
            {
                Location = new Point(0, 0),
                Size = new Size(560, 78),
                BackColor = Color.FromArgb(15, 20, 25)
            };
            header.Paint += (s, e) =>
            {
                using (Pen p = new Pen(_accent, 2))
                    e.Graphics.DrawLine(p, 0, header.Height - 1, header.Width, header.Height - 1);
            };

            PictureBox pic = new PictureBox
            {
                Location = new Point(22, 16),
                Size = new Size(46, 46),
                SizeMode = PictureBoxSizeMode.Zoom,
                Image = LoadLogo(),
                BackColor = Color.Transparent
            };

            Label lblTitle = new Label
            {
                Text = Program.AppName,
                Font = new Font("Segoe UI", 16f, FontStyle.Bold),
                ForeColor = Color.White,
                Location = new Point(80, 16),
                AutoSize = true
            };

            Label lblSub = new Label
            {
                Text = "Version " + Program.AppVersion + "  •  Industrial PLC, Drive, HMI & DCS IP Finder",
                Font = new Font("Segoe UI", 9f, FontStyle.Regular),
                ForeColor = Color.FromArgb(176, 186, 197),
                Location = new Point(82, 44),
                AutoSize = true
            };

            header.Controls.Add(pic);
            header.Controls.Add(lblTitle);
            header.Controls.Add(lblSub);
            Controls.Add(header);

            // Footer band
            Panel footer = new Panel
            {
                Location = new Point(0, 370),
                Size = new Size(560, 58),
                BackColor = _surface
            };
            footer.Paint += (s, e) =>
            {
                using (Pen p = new Pen(_line))
                    e.Graphics.DrawLine(p, 0, 0, footer.Width, 0);
            };

            Label lblBrand = new Label
            {
                Text = "Self-contained · No Python required",
                ForeColor = _muted,
                Font = new Font("Segoe UI", 8.5f),
                Location = new Point(22, 20),
                AutoSize = true
            };

            _btnSecondary = new Button
            {
                Text = "Cancel",
                Size = new Size(92, 31),
                Location = new Point(342, 14),
                FlatStyle = FlatStyle.System
            };
            _btnSecondary.Click += (s, e) => Close();

            _btnPrimary = new Button
            {
                Text = "Install",
                Size = new Size(104, 31),
                Location = new Point(442, 14),
                FlatStyle = FlatStyle.Flat,
                BackColor = _accent,
                ForeColor = Color.White,
                Font = new Font("Segoe UI", 9.25f, FontStyle.Bold),
                Cursor = Cursors.Hand
            };
            _btnPrimary.FlatAppearance.BorderSize = 0;
            _btnPrimary.Click += OnPrimaryClick;

            footer.Controls.Add(lblBrand);
            footer.Controls.Add(_btnSecondary);
            footer.Controls.Add(_btnPrimary);
            Controls.Add(footer);
            AcceptButton = _btnPrimary;
        }

        private void BuildOptionsPage(bool initialAllUsers, string initialDir)
        {
            _pageOptions = new Panel
            {
                Location = new Point(0, 78),
                Size = new Size(560, 292),
                BackColor = Color.White
            };

            Label lblIntro = new Label
            {
                Text = "Ready to install Max Ip Finder on your computer.",
                Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
                ForeColor = _ink,
                Location = new Point(24, 18),
                AutoSize = true
            };

            Label lblScope = new Label
            {
                Text = "INSTALL FOR",
                Font = new Font("Segoe UI", 7.8f, FontStyle.Bold),
                ForeColor = _muted,
                Location = new Point(24, 52),
                AutoSize = true
            };

            _rbUser = new RadioButton
            {
                Text = "Just me (recommended — no Administrator prompt needed)",
                Location = new Point(26, 72),
                Size = new Size(490, 22),
                Checked = !initialAllUsers
            };
            _rbAll = new RadioButton
            {
                Text = "All users on this computer (requires Administrator permission)",
                Location = new Point(26, 97),
                Size = new Size(490, 22),
                Checked = initialAllUsers
            };
            _rbUser.CheckedChanged += OnScopeChanged;
            _rbAll.CheckedChanged += OnScopeChanged;

            Label lblDir = new Label
            {
                Text = "DESTINATION FOLDER",
                Font = new Font("Segoe UI", 7.8f, FontStyle.Bold),
                ForeColor = _muted,
                Location = new Point(24, 134),
                AutoSize = true
            };

            _txtDir = new TextBox
            {
                Location = new Point(24, 154),
                Size = new Size(422, 25),
                Text = !string.IsNullOrEmpty(initialDir) ? initialDir : Program.DefaultInstallDir(initialAllUsers)
            };

            Button btnBrowse = new Button
            {
                Text = "Browse…",
                Location = new Point(454, 152),
                Size = new Size(82, 27),
                FlatStyle = FlatStyle.System
            };
            btnBrowse.Click += OnBrowse;

            Label lblOpts = new Label
            {
                Text = "SHORTCUTS",
                Font = new Font("Segoe UI", 7.8f, FontStyle.Bold),
                ForeColor = _muted,
                Location = new Point(24, 198),
                AutoSize = true
            };

            _chkStart = new CheckBox
            {
                Text = "Create Start Menu shortcut",
                Location = new Point(26, 218),
                Size = new Size(250, 22),
                Checked = true
            };

            _chkDesktop = new CheckBox
            {
                Text = "Create Desktop shortcut",
                Location = new Point(26, 243),
                Size = new Size(250, 22),
                Checked = true
            };

            Label lblNote = new Label
            {
                Text = "Tip: Same-subnet scanning works immediately after install.\nCross-subnet scanning uses Npcap if installed (npcap.com).",
                ForeColor = _muted,
                Font = new Font("Segoe UI", 8.2f),
                Location = new Point(282, 220),
                Size = new Size(258, 44)
            };

            _pageOptions.Controls.AddRange(new Control[]
            {
                lblIntro, lblScope, _rbUser, _rbAll, lblDir, _txtDir, btnBrowse, lblOpts, _chkStart, _chkDesktop, lblNote
            });
            Controls.Add(_pageOptions);
        }

        private void BuildProgressPage()
        {
            _pageProgress = new Panel
            {
                Location = new Point(0, 78),
                Size = new Size(560, 292),
                BackColor = Color.White,
                Visible = false
            };

            Label lblHeading = new Label
            {
                Text = "Installing Max Ip Finder…",
                Font = new Font("Segoe UI", 12f, FontStyle.Bold),
                ForeColor = _ink,
                Location = new Point(24, 58),
                AutoSize = true
            };

            _progress = new ProgressBar
            {
                Location = new Point(24, 102),
                Size = new Size(512, 20),
                Minimum = 0,
                Maximum = 100,
                Style = ProgressBarStyle.Continuous
            };

            _lblStatus = new Label
            {
                Text = "Preparing installation...",
                ForeColor = _muted,
                Location = new Point(24, 134),
                Size = new Size(512, 24)
            };

            _pageProgress.Controls.AddRange(new Control[] { lblHeading, _progress, _lblStatus });
            Controls.Add(_pageProgress);
        }

        private void BuildDonePage()
        {
            _pageDone = new Panel
            {
                Location = new Point(0, 78),
                Size = new Size(560, 292),
                BackColor = Color.White,
                Visible = false
            };

            Label lblBadge = new Label
            {
                Text = "✓",
                Font = new Font("Segoe UI", 22f, FontStyle.Bold),
                ForeColor = _accent,
                Location = new Point(24, 34),
                AutoSize = true
            };

            Label lblHeading = new Label
            {
                Text = "Max Ip Finder is ready to use",
                Font = new Font("Segoe UI", 13.5f, FontStyle.Bold),
                ForeColor = _ink,
                Location = new Point(66, 40),
                AutoSize = true
            };

            _lblDonePath = new Label
            {
                Text = "",
                ForeColor = _muted,
                Location = new Point(26, 92),
                Size = new Size(510, 40)
            };

            _chkLaunchFinish = new CheckBox
            {
                Text = "Launch Max Ip Finder now",
                Location = new Point(26, 148),
                Size = new Size(300, 24),
                Checked = true,
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                ForeColor = _ink
            };

            Label lblTip = new Label
            {
                Text = "Same-subnet discovery (EtherNet/IP, Mitsubishi SLMP, Beckhoff ADS, ARP & port check) works right away.\nFor cross-subnet discovery or PLCs with no IP, install Npcap anytime from npcap.com.",
                ForeColor = _muted,
                Font = new Font("Segoe UI", 8.5f),
                Location = new Point(26, 198),
                Size = new Size(508, 48)
            };

            _pageDone.Controls.AddRange(new Control[] { lblBadge, lblHeading, _lblDonePath, _chkLaunchFinish, lblTip });
            Controls.Add(_pageDone);
        }

        private void ShowStep(int step)
        {
            _step = step;
            _pageOptions.Visible = (step == 0);
            _pageProgress.Visible = (step == 1);
            _pageDone.Visible = (step == 2);

            if (step == 0)
            {
                _btnPrimary.Text = "Install";
                _btnPrimary.Enabled = true;
                _btnSecondary.Text = "Cancel";
                _btnSecondary.Enabled = true;
            }
            else if (step == 1)
            {
                _btnPrimary.Text = "Installing…";
                _btnPrimary.Enabled = false;
                _btnSecondary.Enabled = false;
            }
            else
            {
                _btnPrimary.Text = "Finish";
                _btnPrimary.Enabled = true;
                _btnSecondary.Visible = false;
            }
        }

        private void OnScopeChanged(object sender, EventArgs e)
        {
            if (_updatingDirAuto) return;
            _updatingDirAuto = true;
            _txtDir.Text = Program.DefaultInstallDir(_rbAll.Checked);
            _updatingDirAuto = false;
        }

        private void OnBrowse(object sender, EventArgs e)
        {
            using (FolderBrowserDialog dlg = new FolderBrowserDialog())
            {
                dlg.Description = "Choose where to install Max Ip Finder:";
                dlg.SelectedPath = _txtDir.Text;
                if (dlg.ShowDialog(this) == DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.SelectedPath))
                {
                    string picked = dlg.SelectedPath.TrimEnd('\\', '/');
                    if (!picked.EndsWith(Program.AppName, StringComparison.OrdinalIgnoreCase))
                        picked = Path.Combine(picked, Program.AppName);
                    _txtDir.Text = picked;
                }
            }
        }

        private void OnPrimaryClick(object sender, EventArgs e)
        {
            if (_step == 2)
            {
                if (_chkLaunchFinish.Checked)
                    Program.LaunchInstalledApp(_installedDir);
                Close();
                return;
            }

            if (_step != 0) return;

            bool allUsers = _rbAll.Checked;
            string targetDir = _txtDir.Text.Trim();
            if (string.IsNullOrEmpty(targetDir))
            {
                MessageBox.Show(this, "Please select an installation folder.", Program.AppName + " Setup", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            // Re-launch elevated if installing for all users without Admin rights
            if (allUsers && !Program.IsAdmin())
            {
                try
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = Assembly.GetExecutingAssembly().Location,
                        Arguments = "/ALLUSERS /DIR=\"" + targetDir + "\"",
                        Verb = "runas",
                        UseShellExecute = true
                    });
                    Close();
                }
                catch
                {
                    MessageBox.Show(this, "Administrator permission is required to install for all users.\nYou can select 'Just me' to install without elevation.", Program.AppName + " Setup", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                return;
            }

            bool mkStart = _chkStart.Checked;
            bool mkDesk = _chkDesktop.Checked;
            ShowStep(1);

            Thread worker = new Thread(() =>
            {
                try
                {
                    InstallerEngine.Install(targetDir, allUsers, mkStart, mkDesk, (pct, msg) =>
                    {
                        BeginInvoke(new Action(() =>
                        {
                            _progress.Value = Math.Max(0, Math.Min(100, pct));
                            _lblStatus.Text = msg;
                        }));
                    });
                    _installedDir = Path.GetFullPath(targetDir);
                    BeginInvoke(new Action(() =>
                    {
                        _lblDonePath.Text = "Installed to:\n" + _installedDir + "\n(Listed in Windows Installed Apps for easy removal.)";
                        ShowStep(2);
                    }));
                }
                catch (Exception ex)
                {
                    BeginInvoke(new Action(() =>
                    {
                        MessageBox.Show(this, "Installation failed:\n" + ex.Message, Program.AppName + " Setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
                        ShowStep(0);
                    }));
                }
            });
            worker.IsBackground = true;
            worker.Start();
        }
    }
}
