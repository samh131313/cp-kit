@{
  # Fill these in from the competition README BEFORE running.
  AuthorizedAdmins = @()          # e.g. 'alice','bob'   (users who SHOULD be administrators)
  AuthorizedUsers  = @()          # e.g. 'carol','dave'  (standard users from README)
  CriticalServices = @()          # e.g. 'W3SVC','FTPSVC','DNS'  (README says must stay running)
  CriticalSoftware = @()          # e.g. 'Firefox','Notepad++'   (never flagged as unwanted)
  AllowRDP         = $false       # $true if README says RDP is required
  IsFTPRequired    = $false
  IsWebRequired    = $false
  NewPassword      = ''           # used only with -ResetPasswords (min 12 chars, complex)
  ExtraBadSoftware = @()
  ExtraBadFileNames = @()
}
