<# 
.SYNOPSIS
    CyberLAB Active Directory lab builder (standalone).

.DESCRIPTION
    Creates a CyberLAB OU tree, groups, users, and 
    (optionally) deliberate misconfigurations for cybersecurity demos.

    Profiles:
      1 - Clean baseline only
      2 - Baseline + moderate misconfigurations (awareness)
      3 - Baseline + full attack-lab misconfigurations

    WARNING: This script is intended for lab/demo environments only.
             Do NOT run in production.

#>

# Ensure the ActiveDirectory module is available
#requires -Modules ActiveDirectory

[CmdletBinding()]
param()

# ---------------------------
# Configurable lab constants
# ---------------------------

$LabRootOuName = "CyberLAB"
$DefaultUserPasswordPlain = "CyberLAB!2025"   # Lab default password
$DefaultUserPassword = ConvertTo-SecureString $DefaultUserPasswordPlain -AsPlainText -Force

# OU structure under the CyberLAB root. These are *relative* to the root.
$LabOuPaths = @(
    "Corp",
    "Corp/Users",
    "Corp/Users/IT",
    "Corp/Users/HR",
    "Corp/Users/Finance",
    "Corp/Users/Interns",
    "Corp/Computers",
    "Corp/Servers",
    "Corp/ServiceAccounts",
    "Legacy",
    "Staging"
)

# Lab groups (we'll put them in OU=Groups,OU=CyberLAB,...)
$LabGroups = @(
    @{ Name = "IT Admins";                 Description = "IT administrators for CyberLAB"; },
    @{ Name = "Helpdesk Tier 1";           Description = "Front-line helpdesk"; },
    @{ Name = "Helpdesk Tier 2";           Description = "Escalation helpdesk"; },
    @{ Name = "SecOps";                    Description = "Security operations team"; },
    @{ Name = "HR Staff";                  Description = "HR staff"; },
    @{ Name = "Finance Staff";             Description = "Finance staff"; },
    @{ Name = "Local Admin - Workstations";Description = "Local admins on workstations"; },
    @{ Name = "Local Admin - Servers";     Description = "Local admins on servers"; },
    @{ Name = "Remote Access Users";       Description = "Users allowed remote access"; },
    @{ Name = "All Staff";                 Description = "All staff"; },
    @{ Name = "All Contractors";           Description = "All contractors"; },
    @{ Name = "Service - SQL";             Description = "SQL service account group"; },
    @{ Name = "Service - Backup";          Description = "Backup service account group"; }
)

# Lab users (personas)
$LabUsers = @(
    @{
        SamAccountName = "itadmin1";
        GivenName      = "Alex";
        Surname        = "Admin";
        DisplayName    = "Alex Admin";
        OuPath         = "Corp/Users/IT";
        BaselineGroups = @("IT Admins", "All Staff");
        IsServiceAccount = $false;
    },
    @{
        SamAccountName = "helpdesk1";
        GivenName      = "Sam";
        Surname        = "Helpdesk";
        DisplayName    = "Sam Helpdesk";
        OuPath         = "Corp/Users/IT";
        BaselineGroups = @("Helpdesk Tier 1", "All Staff");
        IsServiceAccount = $false;
    },
    @{
        SamAccountName = "secops1";
        GivenName      = "Casey";
        Surname        = "Secops";
        DisplayName    = "Casey SecOps";
        OuPath         = "Corp/Users/IT";
        BaselineGroups = @("SecOps", "All Staff");
        IsServiceAccount = $false;
    },
    @{
        SamAccountName = "hruser1";
        GivenName      = "Hannah";
        Surname        = "HR";
        DisplayName    = "Hannah HR";
        OuPath         = "Corp/Users/HR";
        BaselineGroups = @("HR Staff", "All Staff");
        IsServiceAccount = $false;
    },
    @{
        SamAccountName = "finuser1";
        GivenName      = "Frank";
        Surname        = "Finance";
        DisplayName    = "Frank Finance";
        OuPath         = "Corp/Users/Finance";
        BaselineGroups = @("Finance Staff", "All Staff");
        IsServiceAccount = $false;
    },
    @{
        SamAccountName = "intern1";
        GivenName      = "Ivy";
        Surname        = "Intern";
        DisplayName    = "Ivy Intern";
        OuPath         = "Corp/Users/Interns";
        BaselineGroups = @("All Staff");
        IsServiceAccount = $false;
    },
    @{
        SamAccountName = "svc_sql";
        GivenName      = "SQL";
        Surname        = "Service";
        DisplayName    = "SQL Service Account";
        OuPath         = "Corp/ServiceAccounts";
        BaselineGroups = @("Service - SQL");
        IsServiceAccount = $true;
    },
    @{
        SamAccountName = "svc_backup";
        GivenName      = "Backup";
        Surname        = "Service";
        DisplayName    = "Backup Service Account";
        OuPath         = "Corp/ServiceAccounts";
        BaselineGroups = @("Service - Backup");
        IsServiceAccount = $true;
    },
    @{
        SamAccountName = "oldadmin";
        GivenName      = "Olivia";
        Surname        = "Oldadmin";
        DisplayName    = "Olivia Old Admin";
        OuPath         = "Legacy";
        BaselineGroups = @("IT Admins", "All Staff");
        IsServiceAccount = $false;
    }
)

# Simple counters for summary
$Global:LabSummary = @{
    OUsCreated    = 0
    GroupsCreated = 0
    UsersCreated  = 0
}

# ---------------------------
# Helper functions
# ---------------------------

function Write-Info {
    param([string]$Message)
    Write-Host "[*] $Message" -ForegroundColor Cyan
}

function Write-WarnMsg {
    param([string]$Message)
    Write-Host "[!] $Message" -ForegroundColor Yellow
}

function Write-ErrorMsg {
    param([string]$Message)
    Write-Host "[X] $Message" -ForegroundColor Red
}

function Ensure-ADModule {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
    }
    catch {
        Write-ErrorMsg "Failed to import ActiveDirectory module. Install RSAT / AD tools and try again."
        throw
    }
}

function Get-DomainContext {
    param(
        [System.Management.Automation.PSCredential]$Credential
    )

    try {
        if ($Credential) {
            $domain = Get-ADDomain -Credential $Credential -ErrorAction Stop
        } else {
            $domain = Get-ADDomain -ErrorAction Stop
        }
    }
    catch {
        Write-ErrorMsg "Could not detect Active Directory domain. Are you connected to a domain and running with sufficient rights?"
        throw
    }

    return $domain
}

function Get-LabRootOuDn {
    param(
        [string]$LabRootOuName,
        [string]$DomainDn,
        [System.Management.Automation.PSCredential]$Credential
    )

    $rootOuDn = "OU=$LabRootOuName,$DomainDn"

    try {
        if ($Credential) {
            $existing = Get-ADOrganizationalUnit -LDAPFilter "(ou=$LabRootOuName)" -SearchBase $DomainDn -Credential $Credential -ErrorAction SilentlyContinue
        } else {
            $existing = Get-ADOrganizationalUnit -LDAPFilter "(ou=$LabRootOuName)" -SearchBase $DomainDn -ErrorAction SilentlyContinue
        }

        if (-not $existing) {
            Write-Info "Creating root lab OU: $rootOuDn"
            if ($Credential) {
                New-ADOrganizationalUnit -Name $LabRootOuName -Path $DomainDn -ProtectedFromAccidentalDeletion $true -Credential $Credential | Out-Null
            } else {
                New-ADOrganizationalUnit -Name $LabRootOuName -Path $DomainDn -ProtectedFromAccidentalDeletion $true | Out-Null
            }
            $Global:LabSummary.OUsCreated++
        }
    }
    catch {
        Write-ErrorMsg "Failed to create or retrieve root OU $rootOuDn. $_"
        throw
    }

    return $rootOuDn
}

function Ensure-LabOuPath {
    param(
        [string]$RelativePath,   # e.g. "Corp/Users/IT"
        [string]$RootOuName,
        [string]$DomainDn,
        [System.Management.Automation.PSCredential]$Credential
    )

    # Ensure root OU exists
    $currentDn = Get-LabRootOuDn -LabRootOuName $RootOuName -DomainDn $DomainDn -Credential $Credential

    if ([string]::IsNullOrWhiteSpace($RelativePath)) {
        return $currentDn
    }

    $elements = $RelativePath -split "/"

    foreach ($elem in $elements) {
        $nextDn = "OU=$elem,$currentDn"

        try {
            if ($Credential) {
                $ou = Get-ADOrganizationalUnit -Filter "distinguishedName -eq '$nextDn'" -Credential $Credential -ErrorAction SilentlyContinue
            } else {
                $ou = Get-ADOrganizationalUnit -Filter "distinguishedName -eq '$nextDn'" -ErrorAction SilentlyContinue
            }

            if (-not $ou) {
                Write-Info "Creating OU: $nextDn"
                if ($Credential) {
                    New-ADOrganizationalUnit -Name $elem -Path $currentDn -ProtectedFromAccidentalDeletion $false -Credential $Credential | Out-Null
                } else {
                    New-ADOrganizationalUnit -Name $elem -Path $currentDn -ProtectedFromAccidentalDeletion $false | Out-Null
                }
                $Global:LabSummary.OUsCreated++
            }

            $currentDn = $nextDn
        }
        catch {
            Write-ErrorMsg "Failed to create or retrieve OU $nextDn. $_"
            throw
        }
    }

    return $currentDn
}

function Ensure-LabGroups {
    param(
        [array]$Groups,
        [string]$RootOuName,
        [string]$DomainDn,
        [System.Management.Automation.PSCredential]$Credential
    )

    # Put all lab groups into OU=Groups,OU=CyberLAB,...
    $groupsOuPath = "Groups"
    $groupsOuDn = Ensure-LabOuPath -RelativePath $groupsOuPath -RootOuName $RootOuName -DomainDn $DomainDn -Credential $Credential

    foreach ($g in $Groups) {
        $name = $g.Name
        try {
            if ($Credential) {
                $existing = Get-ADGroup -Identity $name -Credential $Credential -ErrorAction SilentlyContinue
            } else {
                $existing = Get-ADGroup -Identity $name -ErrorAction SilentlyContinue
            }

            if (-not $existing) {
                Write-Info "Creating group: $name"
                if ($Credential) {
                    New-ADGroup -Name $name `
                                -GroupScope Global `
                                -GroupCategory Security `
                                -Path $groupsOuDn `
                                -Description $g.Description `
                                -Credential $Credential | Out-Null
                } else {
                    New-ADGroup -Name $name `
                                -GroupScope Global `
                                -GroupCategory Security `
                                -Path $groupsOuDn `
                                -Description $g.Description | Out-Null
                }
                $Global:LabSummary.GroupsCreated++
            }
            else {
                Write-Info "Group already exists: $name (skipping create)"
            }
        }
        catch {
            Write-ErrorMsg "Failed to create or check group $name. $_"
        }
    }

    # Baseline nesting: IT Admins -> Domain Admins (for realism)
    try {
        Write-Info "Ensuring 'IT Admins' is a member of 'Domain Admins' (baseline admin model)"
        if ($Credential) {
            Add-ADGroupMember -Identity "Domain Admins" -Members "IT Admins" -Credential $Credential -ErrorAction SilentlyContinue
        } else {
            Add-ADGroupMember -Identity "Domain Admins" -Members "IT Admins" -ErrorAction SilentlyContinue
        }
    }
    catch {
        Write-WarnMsg "Could not add IT Admins to Domain Admins (might already be a member). $_"
    }
}

function Ensure-LabUsers {
    param(
        [array]$Users,
        [string]$RootOuName,
        [string]$DomainDn,
        [string]$DnsRoot,
        [System.Security.SecureString]$DefaultPassword,
        [System.Management.Automation.PSCredential]$Credential
    )

    foreach ($u in $Users) {
        $sam = $u.SamAccountName
        $ouRelPath = $u.OuPath
        $ouDn = Ensure-LabOuPath -RelativePath $ouRelPath -RootOuName $RootOuName -DomainDn $DomainDn -Credential $Credential
        $upn = "$sam@$DnsRoot"

        try {
            if ($Credential) {
                $existingUser = Get-ADUser -Filter "SamAccountName -eq '$sam'" -Credential $Credential -ErrorAction SilentlyContinue
            } else {
                $existingUser = Get-ADUser -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue
            }

            if (-not $existingUser) {
                Write-Info "Creating user: $sam in $ouDn"

                $params = @{
                    Name                  = $u.DisplayName
                    SamAccountName        = $sam
                    GivenName             = $u.GivenName
                    Surname               = $u.Surname
                    DisplayName           = $u.DisplayName
                    UserPrincipalName     = $upn
                    AccountPassword       = $DefaultPassword
                    Enabled               = $true
                    ChangePasswordAtLogon = $false
                    Path                  = $ouDn
                }

                if ($u.IsServiceAccount) {
                    $params.PasswordNeverExpires = $true
                }

                if ($Credential) {
                    $params.Credential = $Credential
                }

                New-ADUser @params | Out-Null
                $Global:LabSummary.UsersCreated++
            }
            else {
                Write-Info "User already exists: $sam (will still ensure group membership)"
            }

            # Ensure baseline group memberships
            foreach ($g in $u.BaselineGroups) {
                try {
                    if ($Credential) {
                        Add-ADGroupMember -Identity $g -Members $sam -Credential $Credential -ErrorAction SilentlyContinue
                    } else {
                        Add-ADGroupMember -Identity $g -Members $sam -ErrorAction SilentlyContinue
                    }
                }
                catch {
                    Write-WarnMsg "Could not add $sam to group $g. $_"
                }
            }

        }
        catch {
            Write-ErrorMsg "Failed to create or update user $sam. $_"
        }
    }
}

function Apply-Misconfigurations {
    param(
        [int]$ProfileLevel,
        [System.Management.Automation.PSCredential]$Credential
    )

    Write-WarnMsg "Applying misconfigurations for profile level $ProfileLevel ..."
    Write-WarnMsg "These changes are intentionally insecure and for lab use only."

    # Profile 2: Moderate misconfig (awareness)
    if ($ProfileLevel -ge 2) {
        try {
            Write-Info "Setting password never expires for key accounts (awareness profile)"
            $targets = @("itadmin1", "svc_sql", "svc_backup")

            foreach ($t in $targets) {
                if ($Credential) {
                    Set-ADUser -Identity $t -PasswordNeverExpires $true -Credential $Credential -ErrorAction SilentlyContinue
                } else {
                    Set-ADUser -Identity $t -PasswordNeverExpires $true -ErrorAction SilentlyContinue
                }
            }
        }
        catch {
            Write-WarnMsg "Failed to update PasswordNeverExpires on some accounts. $_"
        }

        try {
            Write-Info "Adding 'Remote Access Users' group to 'Local Admin - Workstations' (over-broad remote admin)"
            if ($Credential) {
                Add-ADGroupMember -Identity "Local Admin - Workstations" -Members "Remote Access Users" -Credential $Credential -ErrorAction SilentlyContinue
            } else {
                Add-ADGroupMember -Identity "Local Admin - Workstations" -Members "Remote Access Users" -ErrorAction SilentlyContinue
            }
        }
        catch {
            Write-WarnMsg "Could not nest Remote Access Users into Local Admin - Workstations. $_"
        }
    }

    # Profile 3: Full attack-lab misconfig
    if ($ProfileLevel -ge 3) {
        try {
            Write-Info "Adding 'Helpdesk Tier 1' group directly to 'Domain Admins' (classic over-privileged helpdesk)"
            if ($Credential) {
                Add-ADGroupMember -Identity "Domain Admins" -Members "Helpdesk Tier 1" -Credential $Credential -ErrorAction SilentlyContinue
            } else {
                Add-ADGroupMember -Identity "Domain Admins" -Members "Helpdesk Tier 1" -ErrorAction SilentlyContinue
            }
        }
        catch {
            Write-WarnMsg "Could not add Helpdesk Tier 1 to Domain Admins. $_"
        }

        try {
            Write-Info "Adding 'All Staff' to 'Local Admin - Workstations' (everybody is a local admin)"
            if ($Credential) {
                Add-ADGroupMember -Identity "Local Admin - Workstations" -Members "All Staff" -Credential $Credential -ErrorAction SilentlyContinue
            } else {
                Add-ADGroupMember -Identity "Local Admin - Workstations" -Members "All Staff" -ErrorAction SilentlyContinue
            }
        }
        catch {
            Write-WarnMsg "Could not add All Staff to Local Admin - Workstations. $_"
        }

        try {
            Write-Info "Making service accounts domain admins (over-privileged service accounts)"
            $svcAccounts = @("svc_sql", "svc_backup")
            foreach ($s in $svcAccounts) {
                if ($Credential) {
                    Add-ADGroupMember -Identity "Domain Admins" -Members $s -Credential $Credential -ErrorAction SilentlyContinue
                } else {
                    Add-ADGroupMember -Identity "Domain Admins" -Members $s -ErrorAction SilentlyContinue
                }
            }
        }
        catch {
            Write-WarnMsg "Could not add service accounts to Domain Admins. $_"
        }

        try {
            Write-Info "Disabling 'oldadmin' but keeping privileged membership (stale privileged account)"
            if ($Credential) {
                Set-ADUser -Identity "oldadmin" -Enabled $false -Credential $Credential -ErrorAction SilentlyContinue
            } else {
                Set-ADUser -Identity "oldadmin" -Enabled $false -ErrorAction SilentlyContinue
            }
            # Ensure oldadmin is in Domain Admins as well
            if ($Credential) {
                Add-ADGroupMember -Identity "Domain Admins" -Members "oldadmin" -Credential $Credential -ErrorAction SilentlyContinue
            } else {
                Add-ADGroupMember -Identity "Domain Admins" -Members "oldadmin" -ErrorAction SilentlyContinue
            }
        }
        catch {
            Write-WarnMsg "Could not fully apply stale privileged account misconfig for oldadmin. $_"
        }
    }

    Write-WarnMsg "Misconfiguration overlay complete for profile $ProfileLevel."
}

function Show-LabSummary {
    param(
        [int]$ProfileLevel
    )

    Write-Host ""
    Write-Host "===== CyberLAB AD Lab Summary =====" -ForegroundColor Green
    Write-Host "OUs created:    $($Global:LabSummary.OUsCreated)"
    Write-Host "Groups created: $($Global:LabSummary.GroupsCreated)"
    Write-Host "Users created:  $($Global:LabSummary.UsersCreated)"
    Write-Host ""
    Write-Host "Profile chosen: $ProfileLevel"
    if ($ProfileLevel -eq 1) {
        Write-Host "Profile 1 - Clean baseline only (no deliberate misconfigs)"
    }
    elseif ($ProfileLevel -eq 2) {
        Write-Host "Profile 2 - Baseline + moderate misconfigurations (awareness / hygiene demos)"
    }
    elseif ($ProfileLevel -eq 3) {
        Write-Host "Profile 3 - Baseline + heavy misconfigurations (attack/defence lab)"
    }
    Write-Host ""
    Write-Host "NOTE: This environment is intended for CyberLAB demos only. Do not use in production." -ForegroundColor Yellow
    Write-Host "====================================" -ForegroundColor Green
}

# ---------------------------
# Main script logic
# ---------------------------

Write-Host "CyberLAB AD Lab Builder" -ForegroundColor Magenta
Write-Host "WARNING: For lab/demo environments only. Do NOT run in production." -ForegroundColor Yellow
Write-Host ""

Ensure-ADModule

# Prompt for domain admin credentials
Write-Info "Please enter domain credentials (ideally a domain admin account)."
$cred = Get-Credential -Message "Enter domain admin credentials"

# Get domain context
$domain = Get-DomainContext -Credential $cred
$domainDn = $domain.DistinguishedName
$dnsRoot  = $domain.DNSRoot

Write-Info "Detected domain: $($domain.Name) ($dnsRoot)"
Write-Info "Domain DN: $domainDn"
Write-Host ""

# Simple sanity warning if domain name doesn't look like a lab
if ($domain.Name -notmatch "lab|demo|test|cyber") {
    Write-WarnMsg "Domain does not look like a lab/demo domain. Make sure you are NOT on production."
    $confirm = Read-Host "Type 'YES' to continue anyway, or anything else to abort"
    if ($confirm -ne "YES") {
        Write-ErrorMsg "Aborting at user request."
        exit 1
    }
}

# Choose profile
Write-Host "Choose lab profile:" -ForegroundColor Cyan
Write-Host "  1) Clean baseline only"
Write-Host "  2) Baseline + moderate misconfigurations (awareness)"
Write-Host "  3) Baseline + full attack-lab misconfigurations"
$profileInput = Read-Host "Enter 1, 2 or 3 [default: 1]"

if ([string]::IsNullOrWhiteSpace($profileInput)) {
    $profileLevel = 1
} else {
    [void][int]::TryParse($profileInput, [ref]$profileLevel)
    if ($profileLevel -lt 1 -or $profileLevel -gt 3) {
        Write-WarnMsg "Invalid selection. Defaulting to profile 1 (clean baseline)."
        $profileLevel = 1
    }
}

Write-Host ""
Write-Info "Using profile level: $profileLevel"

# Build OUs
Write-Info "Creating OU structure under OU=$LabRootOuName,$domainDn ..."
foreach ($path in $LabOuPaths) {
    [void] (Ensure-LabOuPath -RelativePath $path -RootOuName $LabRootOuName -DomainDn $domainDn -Credential $cred)
}

# Build groups
Write-Info "Creating lab groups ..."
Ensure-LabGroups -Groups $LabGroups -RootOuName $LabRootOuName -DomainDn $domainDn -Credential $cred

# Build users
Write-Info "Creating lab users and baseline group memberships ..."
Ensure-LabUsers -Users $LabUsers -RootOuName $LabRootOuName -DomainDn $domainDn -DnsRoot $dnsRoot -DefaultPassword $DefaultUserPassword -Credential $cred

# Apply misconfigs if profile > 1
if ($profileLevel -gt 1) {
    Apply-Misconfigurations -ProfileLevel $profileLevel -Credential $cred
} else {
    Write-Info "Profile 1 selected; skipping misconfiguration overlay."
}

# Show summary
Show-LabSummary -ProfileLevel $profileLevel
