# Contributing

Thanks for improving Download Guard.

## Development requirements

- Windows 10/11 (Windows 11 preferred)
- .NET Framework 4.8, which ships with Windows; no .NET SDK is required
- PowerShell 5.1+
- Python 3 for the IPC and fixture tests

## Build and test

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\test.ps1
```

Generated files live under `dist/` and are intentionally ignored by Git.

## Pull requests

- Keep the security boundary intact: never add silent blocking or deletion.
- Do not add telemetry, ads, bundling, or broad browser permissions.
- Add or update a regression test for behavior changes.
- Keep user-facing strings in Chinese unless the change is documentation-only.
- Update `README.md` and the design notes when behavior or limitations change.
- Explain any new network access, file write, registry write, or process launch.

## Test fixtures

Fixtures under `tests/fixtures/` are inert text/PE samples used only for local
detection tests. They must never install software, persist, or contact the network.
