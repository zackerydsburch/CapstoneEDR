# package.ps1 - builds Capstone EDR and assembles the release zip.
#
# Run this on the DEVELOPER machine (yours), from the project root, in
# Developer PowerShell for Visual Studio. Users never run this - they just
# download the zip it produces from GitHub Releases.
#
# Needs: Visual Studio C++ build tools, CMake, a JDK 17+ (javac, jar, jlink
# on PATH), and the Zydis submodule checked out.
#
# Usage:  .\package.ps1            (version defaults to 1.0.0)
#         .\package.ps1 -Version 1.0.1

param([string]$Version = "1.0.0")
$ErrorActionPreference = "Stop"

$root = $PSScriptRoot
$dist = Join-Path $root "dist\CapstoneEDR"
$zip  = Join-Path $root "dist\CapstoneEDR-$Version-win-x64.zip"

Write-Host "== Building C++ (Release, x64) =="
cmake -S $root -B (Join-Path $root "build") -A x64
cmake --build (Join-Path $root "build") --config Release

Write-Host "== Building Java console =="
$classes = Join-Path $root "build\java"
if (Test-Path $classes) { Remove-Item $classes -Recurse -Force }
New-Item -ItemType Directory -Path $classes | Out-Null
javac -d $classes (Join-Path $root "java_ui\EDRConsole.java")
jar cfe (Join-Path $root "build\EDRConsole.jar") EDRConsole -C $classes .

Write-Host "== Assembling release folder =="
if (Test-Path $dist) { Remove-Item $dist -Recurse -Force }
New-Item -ItemType Directory -Path $dist | Out-Null
$rel = Join-Path $root "build\Release"
Copy-Item (Join-Path $rel "CapstoneEDR.exe")  $dist
Copy-Item (Join-Path $rel "injector.exe")     $dist
Copy-Item (Join-Path $rel "read_guard.dll")   $dist
Copy-Item (Join-Path $root "build\EDRConsole.jar") $dist
Copy-Item (Join-Path $root "README.md")       $dist

Write-Host "== Bundling a minimal Java runtime =="
# Only the modules the console uses: core + Swing/AWT (java.desktop).
jlink --add-modules java.base,java.desktop --strip-debug --no-header-files `
      --no-man-pages --output (Join-Path $dist "runtime")

Write-Host "== Zipping =="
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path $dist -DestinationPath $zip
Write-Host "Done: $zip"
