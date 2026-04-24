rule SocialEngineering_Urgency {
    meta:
        description = "Detects high-urgency social engineering keywords used in phishing."
        author = "CyberGuard"
    strings:
        $u1  = "account will be suspended" nocase
        $u2  = "immediate action required" nocase
        $u3  = "verify your account" nocase
        $u4  = "validate your login" nocase
        $u5  = "unauthorized login attempt" nocase
        $u6  = "update your payment info" nocase
        $u7  = "click here to secure" nocase
        $u8  = "password expires in" nocase
        $u9  = "your account has been locked" nocase
        $u10 = "suspicious activity detected" nocase
        $u11 = "confirm your identity" nocase
        $u12 = "limited time offer" nocase
        $u13 = "act now or lose" nocase
        $u14 = "your account will be closed" nocase
    condition:
        any of them
}

rule Credential_Phishing {
    meta:
        description = "Detects credential harvesting patterns common in phishing."
        author = "CyberGuard"
    strings:
        $p1 = "enter your username and password" nocase
        $p2 = "login to verify" nocase
        $p3 = "sign in to confirm" nocase
        $p4 = "update your credentials" nocase
        $p5 = "your password has been compromised" nocase
        $p6 = "reset your password immediately" nocase
    condition:
        any of them
}

rule Crypto_Scam {
    meta:
        description = "Detects common crypto-currency scam phrasing."
        author = "CyberGuard"
    strings:
        $c1 = "send bitcoin to this address" nocase
        $c2 = "guaranteed returns" nocase
        $c3 = "double your crypto" nocase
        $c4 = "has been deposited into your wallet" nocase
        $c5 = "bitcoin wallet" nocase
        $c6 = "ethereum transfer" nocase
    condition:
        2 of them
}

rule Invoice_Scam {
    meta:
        description = "Detects fake invoice/payment scam patterns."
        author = "CyberGuard"
    strings:
        $i1 = "invoice attached" nocase
        $i2 = "payment overdue" nocase
        $i3 = "outstanding balance" nocase
        $i4 = "wire transfer required" nocase
        $i5 = "bank account details" nocase
    condition:
        2 of them
}

rule Malicious_Attachment {
    meta:
        description = "Detects references to potentially malicious attachment types."
        author = "CyberGuard"
    strings:
        $a1 = ".exe attachment" nocase
        $a2 = "enable macros" nocase
        $a3 = "enable content" nocase
        $a4 = "open the attached file" nocase
        $a5 = "download and run" nocase
    condition:
        any of them
}
