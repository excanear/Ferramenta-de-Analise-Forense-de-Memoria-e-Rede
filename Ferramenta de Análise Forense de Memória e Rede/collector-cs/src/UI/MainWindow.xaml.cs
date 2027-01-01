using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using ForensicCollector.Collectors;
using ForensicCollector.Security;

namespace ForensicCollector.UI;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        LogMessage("🔷 DFIR Forensic Tool inicializado com sucesso!");
        LogMessage($"📅 Data: {DateTime.Now:dd/MM/yyyy HH:mm:ss}");
        LogMessage($"💻 Sistema: {Environment.OSVersion}");
        LogMessage($"👤 Usuário: {Environment.UserName} @ {Environment.MachineName}");
        LogMessage("");
    }

    private void LogMessage(string message)
    {
        Dispatcher.Invoke(() =>
        {
            LogTextBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {message}\n");
            LogTextBox.ScrollToEnd();
        });
    }

    private void SetStatus(string status, bool isProcessing = false)
    {
        Dispatcher.Invoke(() =>
        {
            StatusTextBlock.Text = status;
            ProgressBar.Visibility = isProcessing ? Visibility.Visible : Visibility.Collapsed;
            ProgressBar.IsIndeterminate = isProcessing;
        });
    }

    private void ShowPassword_Changed(object sender, RoutedEventArgs e)
    {
        if (ShowPasswordCheckBox.IsChecked == true)
        {
            PasswordTextBox.Text = PasswordBox.Password;
            PasswordTextBox.Visibility = Visibility.Visible;
            PasswordBox.Visibility = Visibility.Collapsed;
        }
        else
        {
            PasswordBox.Password = PasswordTextBox.Text;
            PasswordBox.Visibility = Visibility.Visible;
            PasswordTextBox.Visibility = Visibility.Collapsed;
        }
    }

    private void SignPackage_Changed(object sender, RoutedEventArgs e)
    {
        SignaturePanel.IsEnabled = SignPackageCheckBox.IsChecked == true;
    }

    private void BrowseOutputPath_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new SaveFileDialog
        {
            Filter = "Forensic Package|*.fpkg|All Files|*.*",
            DefaultExt = ".fpkg",
            FileName = "evidencias.fpkg"
        };
        if (dialog.ShowDialog() == true)
        {
            OutputPathTextBox.Text = dialog.FileName;
        }
    }

    private void BrowsePfxPath_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Filter = "Certificate Files|*.pfx;*.p12|All Files|*.*",
            DefaultExt = ".pfx"
        };
        if (dialog.ShowDialog() == true)
        {
            PfxPathTextBox.Text = dialog.FileName;
        }
    }

    private void BrowseInputPackage_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Filter = "Forensic Package|*.fpkg|All Files|*.*",
            DefaultExt = ".fpkg"
        };
        if (dialog.ShowDialog() == true)
        {
            InputPackageTextBox.Text = dialog.FileName;
        }
    }

    private void BrowseOutputPdf_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new SaveFileDialog
        {
            Filter = "PDF Files|*.pdf|All Files|*.*",
            DefaultExt = ".pdf",
            FileName = "relatorio_forense.pdf"
        };
        if (dialog.ShowDialog() == true)
        {
            OutputPdfTextBox.Text = dialog.FileName;
        }
    }

    private void ClearLog_Click(object sender, RoutedEventArgs e)
    {
        LogTextBox.Clear();
        LogMessage("🗑️ Log limpo.");
    }

    private async void CollectButton_Click(object sender, RoutedEventArgs e)
    {
        // Os valores da tela são lidos antes do Task.Run
        string outputPath = OutputPathTextBox.Text.Trim();
        string password = ShowPasswordCheckBox.IsChecked == true ? PasswordTextBox.Text : PasswordBox.Password;
        bool sign = SignPackageCheckBox.IsChecked == true;
        string pfxPath = PfxPathTextBox.Text.Trim();
        var protection = NoEncryptCheckBox.IsChecked != true ? PackageFormat.Protection.Encrypted
            : UseHmacCheckBox.IsChecked == true ? PackageFormat.Protection.Hmac
            : PackageFormat.Protection.None;
        var selection = new EvidenceSelection(
            Processes: CollectProcessesCheckBox.IsChecked == true,
            Connections: CollectConnectionsCheckBox.IsChecked == true,
            Registry: CollectRegistryCheckBox.IsChecked == true,
            Tasks: CollectTasksCheckBox.IsChecked == true,
            Wmi: CollectWmiCheckBox.IsChecked == true,
            Startup: CollectStartupCheckBox.IsChecked == true,
            Ifeo: CollectIfeoCheckBox.IsChecked == true,
            AppInit: CollectAppInitCheckBox.IsChecked == true);

        // Validation
        if (string.IsNullOrWhiteSpace(outputPath))
        {
            MessageBox.Show("Por favor, especifique o caminho de saída.", "Validação", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (protection != PackageFormat.Protection.None && string.IsNullOrWhiteSpace(password))
        {
            MessageBox.Show("Por favor, especifique uma senha.", "Validação", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (sign)
        {
            if (string.IsNullOrWhiteSpace(pfxPath) || !File.Exists(pfxPath))
            {
                MessageBox.Show("Por favor, especifique um arquivo PFX válido.", "Validação", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
        }

        CollectButton.IsEnabled = false;
        SetStatus("⏳ Coletando evidências...", true);

        try
        {
            var job = new CollectionJob
            {
                OutputPath = outputPath,
                Password = password,
                Protection = protection,
                ExportJson = ExportJsonCheckBox.IsChecked == true,
                PfxPath = sign ? pfxPath : null,
                PfxPassword = PfxPasswordBox.Password,
                Selection = selection
            };
            LogMessage("🚀 Iniciando coleta de evidências");
            await Task.Run(() => job.Run(LogMessage));

            SetStatus("✅ Coleta concluída com sucesso!", false);
            MessageBox.Show($"Evidências coletadas com sucesso!\n\nArquivo: {outputPath}", 
                "Sucesso", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            SetStatus("❌ Erro na coleta", false);
            LogMessage($"❌ ERRO: {ex.Message}");
            MessageBox.Show($"Erro durante a coleta:\n{ex.Message}", "Erro", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            CollectButton.IsEnabled = true;
        }
    }

    private async void AnalyzeButton_Click(object sender, RoutedEventArgs e)
    {
        // Capture UI values BEFORE Task.Run
        string inputPackage = InputPackageTextBox.Text;
        string password = AnalyzePasswordBox.Password;
        string outputPdf = OutputPdfTextBox.Text;
        bool exportIocJson = ExportIocJsonCheckBox.IsChecked == true;
        string? iocJsonPath = exportIocJson ? IocJsonPathTextBox.Text : null;
        bool exportIocCsv = ExportIocCsvCheckBox.IsChecked == true;
        string? iocCsvPath = exportIocCsv ? IocCsvPathTextBox.Text : null;
        bool offlineMode = OfflineModeCheckBox.IsChecked == true;

        // Validation
        if (string.IsNullOrWhiteSpace(inputPackage) || !File.Exists(inputPackage))
        {
            MessageBox.Show("Por favor, especifique um arquivo de pacote válido.", "Validação", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (string.IsNullOrWhiteSpace(outputPdf))
        {
            MessageBox.Show("Por favor, especifique o caminho do PDF de saída.", "Validação", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        AnalyzeButton.IsEnabled = false;
        SetStatus("⏳ Analisando evidências...", true);

        try
        {
            await Task.Run(() => PerformAnalysis(
                inputPackage,
                password,
                outputPdf,
                iocJsonPath,
                iocCsvPath,
                offlineMode
            ));

            SetStatus("✅ Análise concluída com sucesso!", false);
            
            var result = MessageBox.Show($"Análise concluída com sucesso!\n\nRelatório: {outputPdf}\n\nDeseja abrir o relatório?", 
                "Sucesso", MessageBoxButton.YesNo, MessageBoxImage.Information);
            
            if (result == MessageBoxResult.Yes)
            {
                Process.Start(new ProcessStartInfo(outputPdf) { UseShellExecute = true });
            }
        }
        catch (Exception ex)
        {
            SetStatus("❌ Erro na análise", false);
            LogMessage($"❌ ERRO: {ex.Message}");
            MessageBox.Show($"Erro durante a análise:\n{ex.Message}", "Erro", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            AnalyzeButton.IsEnabled = true;
        }
    }

    private void PerformAnalysis(string packagePath, string password, string pdfPath, 
        string? iocJsonPath, string? iocCsvPath, bool offlineMode)
    {
        LogMessage("═══════════════════════════════════════════");
        LogMessage("🔍 INICIANDO ANÁLISE DE EVIDÊNCIAS");
        LogMessage("═══════════════════════════════════════════");
        LogMessage("");

        string javaPath = FindJavaExecutable()
            ?? throw new Exception("Java não encontrado. Instale o Java 17 ou superior.");
        string analyzerJar = FindAnalyzerJar()
            ?? throw new Exception("analyzer.jar não encontrado. Deixe-o na mesma pasta do ForensicCollector.exe ou compile a pasta analyzer-java.");
        LogMessage($"☕ Java: {javaPath}");
        LogMessage($"📦 Analisador: {analyzerJar}");

        var startInfo = new ProcessStartInfo
        {
            FileName = javaPath,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            CreateNoWindow = true
        };
        // A senha vai por variável de ambiente para não aparecer na lista de processos nem no log
        startInfo.Environment[Program.PasswordVariable] = password;
        var args = new List<string>
        {
            "-Dstdout.encoding=UTF-8", "-Dstderr.encoding=UTF-8",         // Java 19+
            "-Dsun.stdout.encoding=UTF-8", "-Dsun.stderr.encoding=UTF-8", // Java 17
            "-jar", analyzerJar, packagePath, "-", pdfPath
        };
        if (!string.IsNullOrWhiteSpace(iocJsonPath)) args.AddRange(new[] { "--ioc-json", iocJsonPath });
        if (!string.IsNullOrWhiteSpace(iocCsvPath)) args.AddRange(new[] { "--ioc-csv", iocCsvPath });
        if (offlineMode) args.Add("--no-network");
        foreach (var arg in args) startInfo.ArgumentList.Add(arg);

        using var process = new Process { StartInfo = startInfo };
        string lastError = string.Empty;

        process.OutputDataReceived += (s, e) => 
        {
            if (!string.IsNullOrWhiteSpace(e.Data))
                LogMessage($"   {e.Data}");
        };

        process.ErrorDataReceived += (s, e) => 
        {
            if (!string.IsNullOrWhiteSpace(e.Data))
            {
                lastError = e.Data;
                LogMessage($"   ⚠️ {e.Data}");
            }
        };

        process.Start();
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        process.WaitForExit();

        if (process.ExitCode != 0)
        {
            throw new Exception(lastError.Length > 0 ? lastError : $"A análise falhou (código {process.ExitCode}).");
        }

        LogMessage("");
        LogMessage("═══════════════════════════════════════════");
        LogMessage("✅ ANÁLISE CONCLUÍDA COM SUCESSO!");
        LogMessage("═══════════════════════════════════════════");
        LogMessage($"📄 Relatório PDF: {pdfPath}");
        if (!string.IsNullOrWhiteSpace(iocJsonPath))
            LogMessage($"💾 IOCs JSON: {iocJsonPath}");
        if (!string.IsNullOrWhiteSpace(iocCsvPath))
            LogMessage($"📊 IOCs CSV: {iocCsvPath}");
        LogMessage("");
    }

    private static string? FindJavaExecutable()
    {
        var folders = new List<string>();
        if (Environment.GetEnvironmentVariable("JAVA_HOME") is { Length: > 0 } javaHome)
            folders.Add(Path.Combine(javaHome, "bin"));
        folders.AddRange((Environment.GetEnvironmentVariable("PATH") ?? string.Empty)
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));

        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        foreach (var vendor in new[] { "Eclipse Adoptium", "Java", "Microsoft" })
        {
            string root = Path.Combine(programFiles, vendor);
            if (Directory.Exists(root))
                folders.AddRange(Directory.GetDirectories(root, "*jdk*").OrderByDescending(d => d).Select(d => Path.Combine(d, "bin")));
        }
        return folders.Select(f => Path.Combine(f.Trim('"'), "java.exe")).FirstOrDefault(File.Exists);
    }

    private static string? FindAnalyzerJar()
    {
        // Na release, o JAR fica ao lado do executável; no código-fonte, em analyzer-java/target
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
            foreach (var relative in new[] { "analyzer.jar", @"analyzer-java\target\analyzer.jar" })
                if (File.Exists(Path.Combine(dir.FullName, relative)))
                    return Path.Combine(dir.FullName, relative);
        return null;
    }
}
