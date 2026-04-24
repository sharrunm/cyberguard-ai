rule ExampleMalwareRule {
    meta:
        description = "This is an example YARA rule to detect a specific string often found in dummy malware files."
        author = "Security Team"
        date = "2023-10-27"
    
    strings:
        // ASCII string detection
        $string1 = "MALICIOUS_TEST_STRING_123"
        // Hexadecimal signature detection (e.g., standard MZ header for Windows Executables)
        $mz_header = { 4D 5A }
        
    condition:
        // A simple condition: The file must have the MZ header (be an executable) 
        // AND contain the suspicious string.
        $mz_header at 0 and $string1
}

rule EICAR_Test_File {
    meta:
        description = "Standard EICAR antivirus test file detection"
        author = "Security Team"

    strings:
        $eicar_string = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    condition:
        $eicar_string
}
