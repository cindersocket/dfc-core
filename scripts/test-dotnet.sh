#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$repo_root"

dotnet test bindings/dotnet/Dfc.sln -c Release
dotnet test bindings/dotnet/tests/Dfc.Tests/Dfc.Tests.csproj -c Release --no-build \
    --filter FullyQualifiedName~ReplayPlanTests \
    --logger "console;verbosity=detailed"
dotnet run --project examples/dotnet/Dfc.TransceiveExample.csproj -c Release -- \
    examples/credentials/v7-minimal.dfcb
