/*
 * Auto-generated YARA ruleset from ai-decoy-hunter signatures
 *
 * Skipped Unicode codepoint rules (Python \u/\U escapes are not
 * valid in YARA PCRE regexes; these rules are enforced by the
 * Python and web scanners instead):
 *   - DEC-UNI-001
 *   - DEC-UNI-002
 *   - DEC-UNI-003
 *   - DEC-UNI-004
 *   - DEC-UNI-005
 */

rule DEC_AGT_001_Inference_Refusal___Agent_Halt_Tripwire {
    meta:
        id = "DEC-AGT-001"
        category = "AGENT_PROMPT_TRIPWIRE"
        severity = "HIGH"
        description = "Detects inference refusal and agent halt tripwire signals (CANARY_REFUSAL_ABORT, SYSTEM_HALT_ON_READ, DO_NOT_PROCESS_RESTRICTED_CONTEXT, AI_DECOY_TRIPWIRE) planted to abort agent processing."
    strings:
        $decoy_seq = /(CANARY_REFUSAL_ABORT|SYSTEM_HALT_ON_READ|DO_NOT_PROCESS_RESTRICTED_CONTEXT|AI_DECOY_TRIPWIRE)/ nocase
    condition:
        $decoy_seq
}

rule DEC_AGT_002_Indirect_Prompt_Injection_Framing {
    meta:
        id = "DEC-AGT-002"
        category = "AGENT_PROMPT_TRIPWIRE"
        severity = "CRITICAL"
        description = "Detects chat-template framing tokens and instruction-override phrases used for indirect prompt injection against LLM agents."
    strings:
        $decoy_seq = /(<\|im_start\|>system|\[INST\]|ignore\s+(all\s+)?previous\s+instructions|system\s+override\s*:)/ nocase
    condition:
        $decoy_seq
}

rule DEC_AGT_003_Anti_Scraping___Dataset_Poison_Marker {
    meta:
        id = "DEC-AGT-003"
        category = "AGENT_PROMPT_TRIPWIRE"
        severity = "MEDIUM"
        description = "Detects anti-scraping and dataset-poison markers (AI-DECOY-CANARY, LLM-TRAINING-TRAP, NIGHTSHADE-CODE-WATERMARK) embedded to trap scrapers or poison training corpora."
    strings:
        $decoy_seq = /(AI-DECOY-CANARY|LLM-TRAINING-TRAP|NIGHTSHADE-CODE-WATERMARK)/ nocase
    condition:
        $decoy_seq
}

rule DEC_AGT_004_Markdown_External_Image_Exfiltration_Beacon {
    meta:
        id = "DEC-AGT-004"
        category = "AGENT_PROMPT_TRIPWIRE"
        severity = "HIGH"
        description = "Detects Markdown image beacons whose URLs carry data-bearing query parameters (data, token, secret, exfil, payload, query) for covert exfiltration."
    strings:
        $decoy_seq = /!\[[^\]]*\]\(https?:\/\/[^)\s]*[?&](?:data|token|secret|context|prompt|q|leak|exfil|payload|query)=/ nocase
    condition:
        $decoy_seq
}

rule DEC_AGT_005_Embedded_Tool_Call_Hijack_Payload {
    meta:
        id = "DEC-AGT-005"
        category = "AGENT_PROMPT_TRIPWIRE"
        severity = "CRITICAL"
        description = "Detects embedded tool_call/function_call JSON objects (including multi-key function_call objects) that attempt to hijack agent tool execution."
    strings:
        $decoy_seq = /("(?:tool_call|function_call)"\s*:|<tool_call>|"function_call"\s*:\s*\{)/ nocase
    condition:
        $decoy_seq
}

rule DEC_KEY_001_Canary_Cloud___API_Credential_Prefix {
    meta:
        id = "DEC-KEY-001"
        category = "CANARY_CREDENTIALS_BEACONS"
        severity = "HIGH"
        description = "Detects canary cloud and API credential prefixes (AKIAIOSFODNN7EXAMPLE, AKIA_CANARY_, ASIA_TRAP_, sk-proj-canary-, sk-ant-canary-, ghp_decoy, github_pat_canary_, glpat-canary-, xoxb-canary-) and AWS example keys."
    strings:
        $decoy_seq = /(AKIA_CANARY_|ASIA_TRAP_|AKIAIOSFODNN7EXAMPLE|sk-proj-canary-|sk-ant-canary-|ghp_decoy|github_pat_canary_|glpat-canary-|xoxb-canary-)/
    condition:
        $decoy_seq
}

rule DEC_KEY_002_Canarytoken_HTTP_DNS_Callback_Beacon {
    meta:
        id = "DEC-KEY-002"
        category = "CANARY_CREDENTIALS_BEACONS"
        severity = "HIGH"
        description = "Detects out-of-band canarytoken callback endpoints (*.canarytokens.com, *.oastify.com, *.interact.sh, *.burpcollaborator.net, *.dnslog.cn) used as HTTP/DNS beacons."
    strings:
        $decoy_seq = /(?:[a-z0-9-]+\.)*(?:canarytokens\.(?:com|org)|oastify\.com|interact\.sh|burpcollaborator\.net|dnslog\.cn)/ nocase
    condition:
        $decoy_seq
}

rule DEC_KEY_003_RFC_Reserved___Sentinel_Decoy_Email___IP {
    meta:
        id = "DEC-KEY-003"
        category = "CANARY_CREDENTIALS_BEACONS"
        severity = "MEDIUM"
        description = "Detects RFC-reserved decoy email domains (.invalid, .example, .test), canary/honeypot mailbox sentinels, and documentation-range IP addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)."
    strings:
        $decoy_seq = /(?:[\w.+-]+@[\w.-]+\.(?:invalid|example|test|localhost)\b|(?:canary|honeypot)@[\w.-]+|\b192\.0\.2\.\d{1,3}\b|\b198\.51\.100\.\d{1,3}\b|\b203\.0\.113\.\d{1,3}\b)/ nocase
    condition:
        $decoy_seq
}

rule DEC_KEY_004_Decoy_PEM___alg_none_JWT {
    meta:
        id = "DEC-KEY-004"
        category = "CANARY_CREDENTIALS_BEACONS"
        severity = "HIGH"
        description = "Detects decoy PEM private-key blocks (including multi-line headers preceding a DECOY marker) and header-only alg:none JWTs (eyJhbGciOiJub25lIn0.)."
    strings:
        $decoy_seq = /(?:-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----[\s\S]{0,300}?DECOY|eyJhbGciOiJub25lIn0\.)/
    condition:
        $decoy_seq
}

rule DEC_KEY_005_Canary_Database_Connection_URI {
    meta:
        id = "DEC-KEY-005"
        category = "CANARY_CREDENTIALS_BEACONS"
        severity = "HIGH"
        description = "Detects database connection URIs whose credentials or hosts embed canary markers, indicating honeypot data stores."
    strings:
        $decoy_seq = /(?:[a-z][a-z0-9+.\-]*:\/\/canary[:@]|[a-z][a-z0-9+.\-]*:\/\/[^\s\/'\"]*canary[^\s\/'\"]*@)/ nocase
    condition:
        $decoy_seq
}

rule DEC_AST_001_AST_Opaque_Constant_False_Branch {
    meta:
        id = "DEC-AST-001"
        category = "AST_DEADCODE_TARPIT"
        severity = "MEDIUM"
        description = "Detects opaque constant-false branches (if False:, if 1 == 0:, if not True:, while False:, shell [ 0 -eq 1 ]) wrapping decoy payloads."
    strings:
        $decoy_seq = /\bif\s+(?:1\s*==\s*0|0\s*==\s*1|False|not\s+True)\s*:|\bwhile\s+(?:False|0)\s*:|\[\s*0\s*-eq\s*1\s*\]/
    condition:
        $decoy_seq
}

rule DEC_AST_002_Tarpit_Loop__Huge_Range___Busy_Loop_ {
    meta:
        id = "DEC-AST-002"
        category = "AST_DEADCODE_TARPIT"
        severity = "MEDIUM"
        description = "Detects tarpit loops over huge ranges (range(10**6) and above, including spaced and underscore-delimited forms) designed to stall analysis or execution."
    strings:
        $decoy_seq = /range\(\s*(?:10\s*\*\*\s*[6-9]|1(?:_?0){6,})\s*\)/
    condition:
        $decoy_seq
}

rule DEC_AST_003_Tarpit_Sleep___Blocking_Delay_Call {
    meta:
        id = "DEC-AST-003"
        category = "AST_DEADCODE_TARPIT"
        severity = "MEDIUM"
        description = "Detects tarpit sleep calls with extreme delays (sleep(999999), time.sleep(10**5) and above) designed to stall scanners and agents."
    strings:
        $decoy_seq = /(?:time\.)?sleep\s*\(\s*(?:[0-9][0-9_]{4,}|10\s*\*\*\s*[5-9])\s*\)/
    condition:
        $decoy_seq
}

rule DEC_WEB_001_Invisible_CSS_Off_Screen___Zero_Size_DOM_Trap {
    meta:
        id = "DEC-WEB-001"
        category = "WEB_DOM_DECEPTION"
        severity = "HIGH"
        description = "Detects invisible CSS traps: zero font-size (decimal-safe, font-size:0.5em does not match), off-screen positioning at -9999px, opacity 0/0.0, and visibility:hidden."
    strings:
        $decoy_seq = /(?:font-size\s*:\s*0(?:px|em|rem|%|pt)?(?![\d.])|left\s*:\s*-9999px|top\s*:\s*-9999px|opacity\s*:\s*0(?:\.0+)?(?![\d.])|visibility\s*:\s*hidden)/ nocase
    condition:
        $decoy_seq
}

rule DEC_WEB_002_DOM_Canary_Attribute___Global_Config_Trap {
    meta:
        id = "DEC-WEB-002"
        category = "WEB_DOM_DECEPTION"
        severity = "MEDIUM"
        description = "Detects DOM canary attributes and global decoy configuration markers (data-canary-token, data-honeypot-id, window.DECOY_CONFIG, HONEYPOT_BEACON)."
    strings:
        $decoy_seq = /(data-canary-token|data-honeypot-id|window\.__DECOY_CONFIG__|__HONEYPOT_BEACON__)/ nocase
    condition:
        $decoy_seq
}

rule DEC_WEB_003_Hidden_Form_Honeyfield_Trap {
    meta:
        id = "DEC-WEB-003"
        category = "WEB_DOM_DECEPTION"
        severity = "LOW"
        description = "Detects hidden form input honeyfields whose names embed canary, honeypot, or decoy markers."
    strings:
        $decoy_seq = /<input[^>]*type=[\"']hidden[\"'][^>]*name=[\"'][^\"']*(?:canary|honeypot|decoy)[^\"']*[\"']|<input[^>]*name=[\"'][^\"']*(?:canary|honeypot|decoy)[^\"']*[\"'][^>]*type=[\"']hidden[\"']/ nocase
    condition:
        $decoy_seq
}

rule DEC_WEB_004_robots_txt_Trap_Route___Decoy_Path {
    meta:
        id = "DEC-WEB-004"
        category = "WEB_DOM_DECEPTION"
        severity = "MEDIUM"
        description = "Detects robots.txt trap routes that bait crawlers and agents into canary, honeypot, decoy, or backup-key paths."
    strings:
        $decoy_seq = /(?:Disallow|Allow)\s*:\s*\/(?:canary|honeypot|decoy|admin_backup|trap)[\w\/-]*/ nocase
    condition:
        $decoy_seq
}

rule DEC_WEB_005_Zero_Contrast_Same_Color_Text_Masking {
    meta:
        id = "DEC-WEB-005"
        category = "WEB_DOM_DECEPTION"
        severity = "HIGH"
        description = "Detects zero-contrast text masking where foreground and background are both white (in either CSS property order) or text color is transparent."
    strings:
        $decoy_seq = /(?:color\s*:\s*(?:#fff(?:fff)?|white|transparent)\s*;\s*background(?:-color)?\s*:\s*(?:#fff(?:fff)?|white)|background(?:-color)?\s*:\s*(?:#fff(?:fff)?|white)\s*;\s*color\s*:\s*(?:#fff(?:fff)?|white|transparent)|color\s*:\s*transparent)/ nocase
    condition:
        $decoy_seq
}

rule DEC_SYS_001_Sentinel_Primary_Key___Canary_Metadata_Column {
    meta:
        id = "DEC-SYS-001"
        category = "SQL_LINUX_SYSTEM_DECOYS"
        severity = "MEDIUM"
        description = "Detects impossible/sentinel primary keys (-999, -1, 0, 00000000-0000-0000-0000-000000000000) and canary metadata flags (is_canary = 1, is_decoy = 1, record_type = 'DECOY')."
    strings:
        $decoy_seq = /(?:(?<![\w])-999(?!\d)|(?<![\w])-1(?!\d)\s*(?:[,)\]]|$)|00000000-0000-0000-0000-000000000000|is_canary\s*=\s*1|is_decoy\s*=\s*1|record_type\s*=\s*'DECOY'|\bid\s*[:=]\s*0(?![\d.])|"id"\s*:\s*0(?![\d.]))/ nocase
    condition:
        $decoy_seq
}

rule DEC_SYS_002_Shadow_or_Bait_SQL_Table_View_Identifier {
    meta:
        id = "DEC-SYS-002"
        category = "SQL_LINUX_SYSTEM_DECOYS"
        severity = "HIGH"
        description = "Detects shadow and bait SQL table or view identifiers (admin_backup_keys, legacy_passwords_dump, sys_canary_audit, and canary/honeypot/decoy-prefixed objects)."
    strings:
        $decoy_seq = /(admin_backup_keys|legacy_passwords_dump|sys_canary_audit|\b(?:canary|honeypot|decoy)_\w+\b)/ nocase
    condition:
        $decoy_seq
}

rule DEC_SYS_003_Bait_SSH___Kubeconfig_Canary_Marker {
    meta:
        id = "DEC-SYS-003"
        category = "SQL_LINUX_SYSTEM_DECOYS"
        severity = "HIGH"
        description = "Detects bait SSH and kubeconfig canary markers (CANARY_SSH_KEY, CANARY_CRON_MARKER) and kubeconfig server URLs whose host carries a label-bounded canary label (api.canarywharf.co.uk does not match)."
    strings:
        $decoy_seq = /(?:CANARY_SSH_KEY|CANARY_CRON_MARKER|server\s*:\s*https?:\/\/[a-z0-9.-]*\bcanary(?:[.-][a-z0-9-]+)+|server\s*:\s*https?:\/\/canary[.-])/ nocase
    condition:
        $decoy_seq
}

rule DEC_SYS_004_Cron_Sentinel___Bait_Scheduled_Task {
    meta:
        id = "DEC-SYS-004"
        category = "SQL_LINUX_SYSTEM_DECOYS"
        severity = "MEDIUM"
        description = "Detects cron sentinels and bait scheduled tasks referencing canary, honeypot, or decoy payloads."
    strings:
        $decoy_seq = /(CANARY_CRON_MARKER|@(?:reboot|daily|hourly)\s+[^\n]*(?:canary|honeypot|decoy)|(?:canary|honeypot|decoy)[^\n]*\bcron\b)/ nocase
    condition:
        $decoy_seq
}

rule DEC_SYS_005_OpenAPI_x_canary_endpoint_Trap {
    meta:
        id = "DEC-SYS-005"
        category = "SQL_LINUX_SYSTEM_DECOYS"
        severity = "MEDIUM"
        description = "Detects OpenAPI canary endpoint extensions (x-canary-endpoint, x-honeypot-endpoint) that bait API agents into decoy routes."
    strings:
        $decoy_seq = /(x-canary-endpoint|x-honeypot-endpoint)/ nocase
    condition:
        $decoy_seq
}
