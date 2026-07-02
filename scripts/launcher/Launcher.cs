// Launcher.cs - tiny WinExe launcher for claude-guard-zone.
// Compiled as /target:winexe => NO console window ever. Double-click opens the modern GUI installer.
// It only locates and starts scripts\install-gui.ps1 next to itself, hidden. Rebuild with build.ps1.
using System;
using System.Diagnostics;
using System.IO;
using System.Windows.Forms;

internal static class Launcher
{
    [STAThread]
    private static void Main()
    {
        try
        {
            string dir = Path.GetDirectoryName(Application.ExecutablePath);
            string target = Path.Combine(dir, "scripts", "install-gui.ps1");

            if (!File.Exists(target))
            {
                MessageBox.Show(
                    "No se encontro 'scripts\\install-gui.ps1' junto a este ejecutable.\n" +
                    "Manten el .exe dentro de la carpeta claude-guard-zone.",
                    "claude-guard-zone", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            var psi = new ProcessStartInfo("powershell.exe",
                "-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File \"" + target + "\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = dir
            };
            Process.Start(psi);
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "claude-guard-zone",
                MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}
