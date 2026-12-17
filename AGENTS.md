# Kedr development guide

The project targets Windows x64 with .NET 10 and uses WPF. User-facing text is in Russian. The code is MIT licensed.

## Development

- Build with `dotnet build Kedr.sln -c Release`.
- Run deterministic local tests with `dotnet run --project tests/Kedr.Tests -c Release --no-build` and `node tests/browser.test.mjs`.
- Launch the desktop app with `dotnet run --project src/Kedr`.
- Build distribution files with `pwsh -File scripts/build.ps1`. Output goes in the ignored artifacts directory.
- Visual checks use `dotnet run --project src/Kedr -- --preview` in Debug. The preview uses an empty in-memory history.
- The optional comparison requires an official ClamAV distribution and a current signature database. It contacts EICAR and can trigger the system antivirus.

## Design

- src/Kedr.Core contains scanning, the Windows provider, monitoring, storage, quarantine and the Windows audit.
- src/Kedr owns the desktop UI. browser is a separate Chromium MV3 extension.
- Keep unreadable files, partial scans, warnings, policy blocks and detections distinct.
- Do not execute samples. Default tests use benign fixtures and a fake provider.
- Keep quarantine explicit and reversible. Never overwrite restored files.
- Keep file content, machine-specific health results, personal paths, credentials and signing keys out of commits and public reports.
- When changing scan scope or limits, update README.md and tests in the same change.
