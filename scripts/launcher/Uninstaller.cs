// Uninstaller.cs - tiny WinExe uninstaller launcher for claude-guard-zone.
// Compiled as /target:winexe => NO console window ever. Double-click shows confirmation dialog.
// On confirm, opens a visible PowerShell window to run scripts\uninstall.ps1.
// It locates uninstall.ps1 next to itself. Rebuild with build-uninstaller.ps1.
using System;
using System.Diagnostics;
using System.IO;
using System.Windows.Forms;

internal static class Uninstaller
{
    [STAThread]
    private static void Main()
    {
        try
        {
            // Show confirmation dialog first
            DialogResult result = MessageBox.Show(
                "Desinstalar claude-guard-zone?\n\nSe quitaran los hooks de settings.json " +
                "y se borraran los scripts copiados en ~/.claude.",
                "claude-guard-zone",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2);

            if (result != DialogResult.Yes) return;

            string dir = Path.GetDirectoryName(Application.ExecutablePath);
            string target = Path.Combine(dir, "scripts", "uninstall.ps1");

            if (!File.Exists(target))
            {
                MessageBox.Show(
                    "No se encontro 'scripts\\uninstall.ps1' junto a este ejecutable.\n" +
                    "Mantén el .exe dentro de la carpeta claude-guard-zone.",
                    "claude-guard-zone", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            var psi = new ProcessStartInfo("powershell.exe",
                "-NoProfile -ExecutionPolicy Bypass -File \"" + target + "\"")
            {
                UseShellExecute = false,
                CreateNoWindow = false,  // Show the window so user sees what happens
                WorkingDirectory = dir
            };
            var proc = Process.Start(psi);
            if (proc != null) proc.WaitForExit();

            MessageBox.Show(
                "Desinstalacion completada. Reinicia Claude Code para que deje de cargar los hooks eliminados.",
                "claude-guard-zone",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "claude-guard-zone",
                MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}
