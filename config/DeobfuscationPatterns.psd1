@{
    # Patrones y tablas del motor estatico de desofuscacion (src\core\Deobfuscation.ps1).
    # Se mantienen como datos fuera del codigo para evitar falsos positivos heuristicos de AMSI/antivirus.
    # Nada de este archivo se ejecuta nunca.

    SensitiveKeywords = @(
        'powershell',
        'certutil',
        'bitsadmin',
        'mshta',
        'schtasks',
        'wscript.shell',
        'mppreference',
        'invoke-expression',
        'downloadstring',
        'downloadfile',
        'frombase64string',
        'http://',
        'https://',
        'regsvr32',
        'rundll32',
        'vssadmin',
        'net.webclient',
        'start-process'
    )

    DefenderTamperRegexes = @(
        'Add-MpPreference[^\r\n;|&]*',
        'Set-MpPreference[^\r\n;|&]*',
        'ExclusionPath[^\r\n;|&]*',
        'ExclusionProcess[^\r\n;|&]*',
        'ExclusionExtension[^\r\n;|&]*',
        'DisableRealtimeMonitoring[^\r\n;|&]*',
        'DisableBehaviorMonitoring[^\r\n;|&]*',
        'DisableIOAVProtection[^\r\n;|&]*',
        'DisableAntiSpyware[^\r\n;|&]*',
        'Windows Defender\\Exclusions[^\r\n;|&]*',
        'Command Processor[^\r\n;|&]*AutoRun[^\r\n;|&]*',
        'PSModulePath[^\r\n;|&]*',
        'attrib\s+\+h\s+\+s[^\r\n;|&]*'
    )

    DefenderTamperSummaryPattern = 'Windows Defender|MpPreference|DisableRealtime|Command Processor|attrib\s+\+h'

    CmdlineLolbinPattern = '^\s*"?[^"]*(cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|conhost|forfiles|pcalua|wmic|schtasks|msiexec)(\.exe)?"?(\s|$|[/\-])'

    XorReadablePattern = 'https?://|powershell|cmd(\.exe)?\s|echo |wscript|createobject|function|invoke-|new-object|\bset \w+=|start-process'

    PeHeaderMarkersPattern = 'This program|PE\x00\x00'

    EncodedCommandPattern = '(?i)(?:(?<![A-Za-z0-9])[-/\u2013\u2014\u2015]e(?:c|n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?[\s:]+[''"]?|FromBase64String\(\s*[''"])([A-Za-z0-9+/=]{16,})'

    PsInvokeAliasPattern = '^(iex|invoke-expression)$'

    PsNestedPattern = '\biex\b|invoke-|new-object|powershell|cmd(\.exe)?\s|start-process|\$\w+\s*=|https?://|-join|\[char\]|frombase64'

    WshNestedPattern = 'powershell|cmd(\.exe)?\s|https?://|createobject|wscript|eval\(|execute|new-object|\.run|activexobject'

    # Tablas de Script Encoder (.vbe/.jse), obtenidas del codificador de Windows con textos inertes: pares original/codificado
    ScriptEncoderPattern = '0120121221210212021200122102122100212120200120210212001220012021'

    ScriptEncoderTables = @(
        '0937207E215A2245233A2479255926272776286329622A4D2B512C532D522E202F2630543171322B3366342A3558367F377B383039313A6C3B493D783F5F41294224432F44394533466F4721487549284A424B464C4A4D5C4E484F36504B517D525D536A5450556956235709587059655A745B2C5C775D445E3F5F6D607C61436238635E645B656E6657674C683469726A256B566C736D686E556F4770327135722E7364744F753B762D77417861797A7A227B607C6B7D4E7E3D',
        '0969202C21652272235B24662575264C27452876292A2A432B332C422D202E632F4A305A3138327933323457356C362B37463852394F3A3D3B703D7B3F51417A427E433B4447454146774756485F49264A784B6E4C644D744E674F7D5068513552225355543A5560566A5771586F59495A5C5B5D5C275D595E255F7C6023616D622863316439657F66366754683469626A4E6B306C5E6D736E096F4B70617124724D736B7444752176377753785879487A2E7B507C2D7D297E3F',
        '096420502122224A2361245E255D265B2742286029232A652B5F2C7E2D4F2E522F7A30213146322033263463352A367637473825392C3A293B693D273F6741624241435A446645324673474D484349714A394B7C4C534D484E314F72506E51705249533F544B556A562E577F582859355A7D5B245C2D5D545E375F7B603D616C6234636D644E652B6630676F6874696B6A4C6B336C566D3A6E786F577077713B7244732F74597545765C7768783679587A797B097C757D387E55'
    )
}
