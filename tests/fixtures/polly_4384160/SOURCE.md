The MSBuild files of Polly, unchanged, from https://github.com/App-vNext/Polly
at commit 4384160545134205bb664c2833c91387e1f2e6a7 (2026-12-05), under
Polly's licence (LICENSE, BSD-3-Clause): Directory.Build.props/.targets,
Directory.Packages.props (central versions, per target framework), the
eng/*.props/.targets they import, and two projects (src/Polly.Core,
test/Polly.Core.Tests). The test project takes xunit, Shouldly and the
analyzers from eng/Test.targets, imported as eng/$(ProjectType).targets
(#693).
