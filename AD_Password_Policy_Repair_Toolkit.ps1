[CmdletBinding()]
param(
    [int]$MinimumPasswordLength=-1,
    [int]$PasswordHistoryCount=-1,
    [int]$MaximumPasswordAgeDays=-1,
    [int]$MinimumPasswordAgeDays=-1,
    [int]$LockoutThreshold=-1,
    [int]$LockoutDurationMinutes=-1,
    [int]$LockoutObservationMinutes=-1,
    [switch]$EnableComplexity,
    [switch]$DisableReversibleEncryption,
    [switch]$DryRun,
    [switch]$Yes,
    [string]$LogDirectory="$env:ProgramData\IAmLegionVaal\ADPasswordPolicyRepair"
)

$ErrorActionPreference='Stop'
$ExitInvalidInput=2; $ExitPrerequisite=3; $ExitCancelled=4; $ExitActionFailure=5; $ExitVerificationFailure=6
function Test-Admin {$p=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent());$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}
function Write-Log([string]$Message){$line="{0:u} {1}" -f (Get-Date),$Message;Write-Host $line;Add-Content -LiteralPath $script:LogPath -Value $line}

$requested=$MinimumPasswordLength -ge 0 -or $PasswordHistoryCount -ge 0 -or $MaximumPasswordAgeDays -ge 0 -or $MinimumPasswordAgeDays -ge 0 -or $LockoutThreshold -ge 0 -or $LockoutDurationMinutes -ge 0 -or $LockoutObservationMinutes -ge 0 -or $EnableComplexity -or $DisableReversibleEncryption
if(-not $requested){Write-Error 'Specify at least one policy repair.';exit $ExitInvalidInput}
if($MinimumPasswordLength -ge 0 -and ($MinimumPasswordLength -lt 8 -or $MinimumPasswordLength -gt 64)){Write-Error 'MinimumPasswordLength must be between 8 and 64.';exit $ExitInvalidInput}
if($PasswordHistoryCount -ge 0 -and ($PasswordHistoryCount -lt 0 -or $PasswordHistoryCount -gt 24)){Write-Error 'PasswordHistoryCount must be between 0 and 24.';exit $ExitInvalidInput}
if($MaximumPasswordAgeDays -ge 0 -and ($MaximumPasswordAgeDays -lt 1 -or $MaximumPasswordAgeDays -gt 365)){Write-Error 'MaximumPasswordAgeDays must be between 1 and 365.';exit $ExitInvalidInput}
if($MinimumPasswordAgeDays -ge 0 -and ($MinimumPasswordAgeDays -lt 0 -or $MinimumPasswordAgeDays -gt 30)){Write-Error 'MinimumPasswordAgeDays must be between 0 and 30.';exit $ExitInvalidInput}
if($LockoutThreshold -ge 0 -and ($LockoutThreshold -lt 1 -or $LockoutThreshold -gt 999)){Write-Error 'LockoutThreshold must be between 1 and 999.';exit $ExitInvalidInput}
foreach($value in @($LockoutDurationMinutes,$LockoutObservationMinutes)){if($value -ge 0 -and ($value -lt 1 -or $value -gt 1440)){Write-Error 'Lockout duration and observation values must be between 1 and 1440 minutes.';exit $ExitInvalidInput}}
if(-not(Test-Admin)){Write-Error 'Run from an elevated PowerShell session.';exit $ExitPrerequisite}
try{Import-Module ActiveDirectory -ErrorAction Stop;$domain=Get-ADDomain;$before=Get-ADDefaultDomainPasswordPolicy -Identity $domain.DistinguishedName}catch{Write-Error "Active Directory prerequisites failed: $($_.Exception.Message)";exit $ExitPrerequisite}

New-Item -ItemType Directory -Path $LogDirectory -Force|Out-Null
$stamp=Get-Date -Format 'yyyyMMdd_HHmmss';$script:LogPath=Join-Path $LogDirectory "ADPasswordPolicyRepair_$stamp.log";$backupPath=Join-Path $LogDirectory "DefaultDomainPasswordPolicy_$stamp.xml"
$before|Export-Clixml -LiteralPath $backupPath
Write-Log "Saved current default-domain password policy to $backupPath"

$changes=@();if($MinimumPasswordLength -ge 0){$changes+="minimum length=$MinimumPasswordLength"};if($PasswordHistoryCount -ge 0){$changes+="history=$PasswordHistoryCount"};if($MaximumPasswordAgeDays -ge 0){$changes+="maximum age=$MaximumPasswordAgeDays days"};if($MinimumPasswordAgeDays -ge 0){$changes+="minimum age=$MinimumPasswordAgeDays days"};if($LockoutThreshold -ge 0){$changes+="lockout threshold=$LockoutThreshold"};if($LockoutDurationMinutes -ge 0){$changes+="lockout duration=$LockoutDurationMinutes minutes"};if($LockoutObservationMinutes -ge 0){$changes+="observation window=$LockoutObservationMinutes minutes"};if($EnableComplexity){$changes+='enable complexity'};if($DisableReversibleEncryption){$changes+='disable reversible encryption'}
if($DryRun){Write-Log "[DRY-RUN] Would set: $($changes -join '; ')";exit 0}
if(-not $Yes){$answer=Read-Host ("Modify the default domain password policy: {0}? [y/N]" -f ($changes -join '; '));if($answer -notmatch '^(?i)y(es)?$'){Write-Log '[CANCELLED] No changes were made.';exit $ExitCancelled}}

try{
    $parameters=@{Identity=$domain.DistinguishedName}
    if($MinimumPasswordLength -ge 0){$parameters.MinPasswordLength=$MinimumPasswordLength}
    if($PasswordHistoryCount -ge 0){$parameters.PasswordHistoryCount=$PasswordHistoryCount}
    if($MaximumPasswordAgeDays -ge 0){$parameters.MaxPasswordAge=New-TimeSpan -Days $MaximumPasswordAgeDays}
    if($MinimumPasswordAgeDays -ge 0){$parameters.MinPasswordAge=New-TimeSpan -Days $MinimumPasswordAgeDays}
    if($LockoutThreshold -ge 0){$parameters.LockoutThreshold=$LockoutThreshold}
    if($LockoutDurationMinutes -ge 0){$parameters.LockoutDuration=New-TimeSpan -Minutes $LockoutDurationMinutes}
    if($LockoutObservationMinutes -ge 0){$parameters.LockoutObservationWindow=New-TimeSpan -Minutes $LockoutObservationMinutes}
    if($EnableComplexity){$parameters.ComplexityEnabled=$true}
    if($DisableReversibleEncryption){$parameters.ReversibleEncryptionEnabled=$false}
    Write-Log "[ACTION] Applying selected policy settings to $($domain.DNSRoot)"
    Set-ADDefaultDomainPasswordPolicy @parameters
}catch{Write-Log "[FAILED] $($_.Exception.Message)";exit $ExitActionFailure}

$verifyFailed=$false
try{
    $after=Get-ADDefaultDomainPasswordPolicy -Identity $domain.DistinguishedName
    Write-Log ("[VERIFY] MinLength={0}; History={1}; MaxAge={2}; MinAge={3}; Threshold={4}; Duration={5}; Observation={6}; Complexity={7}; ReversibleEncryption={8}" -f $after.MinPasswordLength,$after.PasswordHistoryCount,$after.MaxPasswordAge,$after.MinPasswordAge,$after.LockoutThreshold,$after.LockoutDuration,$after.LockoutObservationWindow,$after.ComplexityEnabled,$after.ReversibleEncryptionEnabled)
    if($MinimumPasswordLength -ge 0 -and $after.MinPasswordLength -ne $MinimumPasswordLength){$verifyFailed=$true}
    if($PasswordHistoryCount -ge 0 -and $after.PasswordHistoryCount -ne $PasswordHistoryCount){$verifyFailed=$true}
    if($LockoutThreshold -ge 0 -and $after.LockoutThreshold -ne $LockoutThreshold){$verifyFailed=$true}
    if($EnableComplexity -and -not $after.ComplexityEnabled){$verifyFailed=$true}
    if($DisableReversibleEncryption -and $after.ReversibleEncryptionEnabled){$verifyFailed=$true}
}catch{Write-Log "[VERIFY-FAILED] $($_.Exception.Message)";$verifyFailed=$true}
if($verifyFailed){exit $ExitVerificationFailure}
Write-Log '[COMPLETE] Password policy repair and verification completed.'
exit 0
