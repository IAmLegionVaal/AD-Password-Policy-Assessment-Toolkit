# AD Password Policy Assessment Toolkit

A PowerShell toolkit for assessing the default Active Directory password and lockout policy and applying selected guarded corrections.

## Repair

Preview a policy change:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\AD_Password_Policy_Repair_Toolkit.ps1 -MinimumPasswordLength 14 -EnableComplexity -DryRun
```

Examples:

```powershell
.\AD_Password_Policy_Repair_Toolkit.ps1 -MinimumPasswordLength 14 -PasswordHistoryCount 24
.\AD_Password_Policy_Repair_Toolkit.ps1 -MaximumPasswordAgeDays 90 -MinimumPasswordAgeDays 1
.\AD_Password_Policy_Repair_Toolkit.ps1 -LockoutThreshold 10 -LockoutDurationMinutes 15 -LockoutObservationMinutes 15
.\AD_Password_Policy_Repair_Toolkit.ps1 -EnableComplexity -DisableReversibleEncryption -Yes
```

## Repair behavior

- Requires elevation, domain connectivity and the RSAT Active Directory module.
- Changes only explicitly supplied settings on the default domain password policy.
- Supports minimum length, history, maximum and minimum age, lockout threshold, lockout duration, lockout observation window, complexity and reversible-encryption hardening.
- Exports the existing policy to CLIXML before modification.
- Rejects unsafe or out-of-range values, including a zero lockout threshold.
- Supports `-DryRun`, confirmation or `-Yes`, timestamped logs, post-change verification and clear exit codes.

Exit codes are `0` success, `2` invalid input, `3` missing privileges or prerequisites, `4` cancelled, `5` action failure and `6` verification failure.

## Safety

Password-policy changes affect the domain and may impact service accounts, applications and user sign-in. Review fine-grained password policies and operational requirements before changing the default policy. The tool does not create or edit fine-grained password policies.

## Author

Dewald Pretorius — L2 IT Support Engineer
