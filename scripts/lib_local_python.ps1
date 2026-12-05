# Shared by the public source installer and developer setup.
function Test-OspreyPython {
    param([string]$Exe)
    try {
        & $Exe -c "import sys; sys.exit(sys.version_info < (3, 11))" 2>$null
        return ($LASTEXITCODE -eq 0)
    } catch { return $false }
}

function Resolve-LocalVenvPython {
    foreach ($name in @("python.exe", "python3.exe", "py.exe")) {
        $command = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue
        if ($command -and (Test-OspreyPython $command.Source)) { return $command.Source }
    }
    return $null
}
