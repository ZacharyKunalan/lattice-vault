# Makes a GitHub test machine behave like a PC with Smart App Control switched on.
# Only for throwaway machines: it blocks unsigned programs for everyone.
#
# It uses the example policy that Microsoft ships with Windows. The real Smart App
# Control also asks Microsoft's cloud whether an unsigned file is well known. That
# answer is not available here, so the unsigned libraries that the app needs are
# listed below. Anything unsigned that is not listed gets blocked, and the test of
# the app then fails.
$ErrorActionPreference = 'Stop'
$needed = @(
    '_argon2_cffi_bindings\_ffi.pyd', '_cffi_backend*.pyd',
    'cryptography\hazmat\bindings\_rust.pyd', 'markupsafe\_speedups*.pyd',
    'pywin32_system32\*.dll', 'win32\_win32sysloader.pyd', 'win32\win32api.pyd',
    'win32comext\propsys\propsys.pyd', 'win32comext\shell\shell.pyd'
)
# Used by the test script itself, not by the app.
$testOnly = @('win32\win32event.pyd', 'win32\win32gui.pyd', 'PIL\_imaging*.pyd')

$policy = "$env:RUNNER_TEMP\policy.xml"
Copy-Item C:\Windows\schemas\CodeIntegrity\ExamplePolicies\SmartAppControl.xml $policy
[xml]$document = Get-Content $policy
foreach ($rule in @($document.SiPolicy.Rules.Rule)) {
    # This rule only works in the copy that is built into Windows.
    if ($rule.Option -match 'Conditional Windows Lockdown') {
        [void]$document.SiPolicy.Rules.RemoveChild($rule)
    }
}
$document.Save($policy)

$rules = @()
foreach ($pattern in $needed + $testOnly) {
    foreach ($file in Get-ChildItem ".venv\Lib\site-packages\$pattern") {
        $rules += New-CIPolicyRule -FilePathRule $file.FullName
    }
}
$merged = "$env:RUNNER_TEMP\merged.xml"
Merge-CIPolicy -OutputFilePath $merged -PolicyPaths $policy -Rules $rules | Out-Null
Set-CIPolicyIdInfo -FilePath $merged -PolicyName 'Smart App Control test' -ResetPolicyID | Out-Null
Set-RuleOption -FilePath $merged -Option 3 -Delete  # 3 is "audit only"
Set-RuleOption -FilePath $merged -Option 18  # allow rules for files in ordinary folders
$id = ([xml](Get-Content $merged)).SiPolicy.PolicyID
ConvertFrom-CIPolicy $merged "$env:RUNNER_TEMP\$id.cip" | Out-Null
CiTool --update-policy "$env:RUNNER_TEMP\$id.cip" -json
Start-Sleep 3

# Prove that the policy is active: this launcher is unsigned, like the one that
# Smart App Control blocked on a real PC.
try { & .venv\Scripts\vault.exe --version } catch { Write-Host 'Unsigned launcher blocked, as expected.'; exit 0 }
throw 'The policy is not blocking unsigned programs.'
