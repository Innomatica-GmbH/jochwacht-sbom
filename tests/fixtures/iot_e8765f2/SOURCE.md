MSBuild files of .NET IoT Libraries, unchanged, from https://github.com/dotnet/iot
at commit e8765f2499c1440412892f4be6af199106db6f20 (2026-12-07), under its licence (LICENSE, MIT):
Directory.Build.props/.targets, eng/Versions.props, eng/Versions.external.props,
eng/Analyzers.props and src/Iot.Device.Bindings/Iot.Device.Bindings.csproj.
Directory.Build.props imports eng/ through $(RepositoryEngineeringDir), which
the Arcade SDK sets outside the repository; eng/Versions.props is imported by
that SDK. The project names Version="$(SystemIOPortsPackageVersion)" (#693).
