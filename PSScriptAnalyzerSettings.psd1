@{
    # Report every default rule. The lint job of .github/workflows/tests.yml fails on
    # Error and Warning findings and lists Information findings without failing.
    Severity     = @('Error', 'Warning', 'Information')
    ExcludeRules = @()
    Rules        = @{
        PSUseCompatibleSyntax = @{
            Enable         = $true
            TargetVersions = @('5.1', '7.0')
        }
    }
}
