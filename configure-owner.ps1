$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$wrangler = Get-Command npx.cmd -ErrorAction SilentlyContinue
if (-not $wrangler) { throw 'Instaleaza Node.js cu npm pentru a rula Wrangler.' }
$ownerSecret = Read-Host 'Parola noua pentru Owner kapy123' -AsSecureString
if ($ownerSecret.Length -eq 0) { throw 'Parola este obligatorie.' }
$adminSecret = Read-Host 'Tokenul admin existent (Enter pentru un token nou)' -AsSecureString
if ($adminSecret.Length -eq 0) {
    $random = [byte[]]::new(32)
    $generator = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $generator.GetBytes($random) } finally { $generator.Dispose() }
    $token = [BitConverter]::ToString($random).Replace('-', '').ToLowerInvariant()
} else {
    $token = [Net.NetworkCredential]::new('', $adminSecret).Password
}
if ($token.Length -lt 32) { throw 'Tokenul admin trebuie sa aiba cel putin 32 de caractere.' }
$secrets = @{
    BLOW_OWNER_PASSWORD = [Net.NetworkCredential]::new('', $ownerSecret).Password
    BLOW_ADMIN_TOKEN = $token
} | ConvertTo-Json -Compress
try {
    $secrets | & $wrangler.Source wrangler secret bulk --name blow-anticheat
    if ($LASTEXITCODE -ne 0) { throw 'Wrangler nu a aplicat secretele.' }
} finally {
    Remove-Variable -Name secrets,token,ownerSecret,adminSecret -ErrorAction SilentlyContinue
}
