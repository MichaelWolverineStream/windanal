#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $lib = Join-Path $PSScriptRoot '..\..\collector\lib'
    . (Join-Path $lib 'Common.ps1')
    . (Join-Path $lib 'Elevated.ps1')

    function New-TestJunction {
        param([string]$Base)
        $target = Join-Path $Base ('t' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $target | Out-Null
        $link = Join-Path $Base ('j' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Junction -Path $link -Target $target | Out-Null
        return @{ link = $link; target = $target }
    }
}

Describe 'Get-WaSafeName' {
    It 'replaces characters that are not safe in file names' {
        Get-WaSafeName 'Microsoft-Windows-DNS-Client/Operational' | Should -Be 'Microsoft-Windows-DNS-Client_Operational'
        Get-WaSafeName 'Windows PowerShell' | Should -Be 'Windows_PowerShell'
    }
    It 'prefixes Windows device names, with or without an extension: <Name>' -TestCases @(
        @{ Name = 'CON' }, @{ Name = 'nul' }, @{ Name = 'COM1' }, @{ Name = 'LPT9' }, @{ Name = 'aux.evtx' }, @{ Name = 'PRN' }
    ) {
        Get-WaSafeName $Name | Should -Be ('_' + $Name)
    }
    It 'leaves names that merely start with a device name' {
        Get-WaSafeName 'CONSOLE' | Should -Be 'CONSOLE'
        Get-WaSafeName 'Auxiliary' | Should -Be 'Auxiliary'
        Get-WaSafeName 'COM10' | Should -Be 'COM10'
    }
}

Describe 'New-WaRunDirectory' {
    It 'creates a fresh folder and never reuses an existing one (unelevated)' {
        $out = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $a = New-WaRunDirectory -OutDir $out -RunName 'H_1' -Elevated $false
        $b = New-WaRunDirectory -OutDir $out -RunName 'H_1' -Elevated $false
        Split-Path $a -Leaf | Should -Be 'H_1'
        Split-Path $b -Leaf | Should -Be 'H_1-2'
        Test-Path -LiteralPath $b -PathType Container | Should -BeTrue
    }
    It 'refuses an output folder that is a junction in an elevated run' {
        $j = New-TestJunction -Base $TestDrive
        { New-WaRunDirectory -OutDir $j.link -RunName 'H_1' -Elevated $true } | Should -Throw '*junction or symbolic link*'
        @(Get-ChildItem -LiteralPath $j.target).Count | Should -Be 0
    }
    It 'stops when the folder it creates turns out to belong to someone else (planted in a race)' {
        $out = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $out | Out-Null
        $script:Planted = Join-Path $out 'H_1'
        New-Item -ItemType Directory -Path $script:Planted | Out-Null
        # Under an elevated shell (e.g. GitHub Actions windows-latest), new folders default to owner
        # BUILTIN\Administrators (S-1-5-32-544). Reassign to the current user's own (non-admin) SID
        # so the folder simulates an unelevated planter on disk; fall back to mocking Get-Acl only
        # when running as SYSTEM (S-1-5-18), which has no non-admin user SID.
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        if ($script:WaAdminSids -notcontains $me.Value) {
            $ownerSec = New-Object System.Security.AccessControl.DirectorySecurity
            $ownerSec.SetOwner($me)
            Set-Acl -LiteralPath $script:Planted -AclObject $ownerSec
            $plantedOwner = (Get-Acl -LiteralPath $script:Planted).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
            $script:WaAdminSids | Should -Not -Contain $plantedOwner
        } else {
            Mock Get-Acl {
                $sec = New-Object System.Security.AccessControl.DirectorySecurity
                $sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-21-1-2-3-1001')))
                return $sec
            }
        }
        # The free-name check runs before the folder appears; the create call then finds it already there.
        # Unfiltered mock so it works on both Pester 5 and Pester 6 (Pester 6 throws on unmatched -ParameterFilter calls).
        Mock Test-Path {
            $p = if ($LiteralPath) { [string](@($LiteralPath)[0]) } else { [string](@($Path)[0]) }
            if ($p -eq $script:Planted) { return $false }
            return ([System.IO.Directory]::Exists($p) -or [System.IO.File]::Exists($p))
        }
        # Without the owner field, so the create call itself does not need elevation in this test.
        Mock New-WaAdminDirectorySecurity { New-Object System.Security.AccessControl.DirectorySecurity }
        { New-WaRunDirectory -OutDir $out -RunName 'H_1' -Elevated $true } | Should -Throw '*created or changed by another program*'
    }
}

Describe 'Reset-WaAcl' {
    BeforeEach {
        $script:WaElevated = $true
        $script:WaErrors.Clear()
        Mock Write-WaLog {}
    }
    AfterEach { $script:WaElevated = $false }

    It 'resets permissions with /L when the run folder holds no links' {
        $run = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Join-Path $run 'events') -Force | Out-Null
        Mock Invoke-WaNative { @{ exit_code = 0; output = @() } }
        Reset-WaAcl -RunDir $run
        Should -Invoke Invoke-WaNative -Times 1 -ParameterFilter {
            $FilePath -eq 'icacls.exe' -and $Arguments[0] -eq $run -and $Arguments -contains '/reset' -and $Arguments -contains '/L'
        }
        $script:WaErrors.Count | Should -Be 0
    }
    It 'does not run icacls when a junction was planted inside the run folder' {
        $run = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $run | Out-Null
        $target = Join-Path $TestDrive ('t' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $target | Out-Null
        New-Item -ItemType Junction -Path (Join-Path $run 'srum') -Target $target | Out-Null
        Mock Invoke-WaNative { throw 'icacls must not run' }
        Reset-WaAcl -RunDir $run
        Should -Invoke Invoke-WaNative -Times 0
        $script:WaErrors.Count | Should -Be 1
        $script:WaErrors[0].message | Should -Match 'NOT reset'
    }
    It 'does nothing in an unelevated run' {
        $script:WaElevated = $false
        Mock Invoke-WaNative { throw 'icacls must not run' }
        Reset-WaAcl -RunDir $TestDrive
        Should -Invoke Invoke-WaNative -Times 0
    }
}
