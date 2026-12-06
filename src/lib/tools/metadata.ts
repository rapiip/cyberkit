import type {
  PrivacyLevel,
  ToolDefinition,
  ToolMaturity,
  ToolProvider,
  ToolTestCoverage,
} from './types';
import {
  getWorkspaceForTool,
  toolWorkspaceAssignments,
  type WorkspaceId,
} from './workspaces';

type BaseToolMetadata = Omit<ToolDefinition, 'execute'>;

export interface ToolMetadata extends BaseToolMetadata {
  workspaceId: WorkspaceId;
  capabilities: string[];
  maturity: ToolMaturity;
  privacyLevel: PrivacyLevel;
  providers: ToolProvider[];
  expectedInputs: Array<{
    id: string;
    label: string;
    type: string;
    required: boolean;
  }>;
  limitations: string[];
  testCoverage: ToolTestCoverage;
}

const rawToolMetadata = [
  {
    "id": "url-analyzer",
    "slug": "url-analyzer",
    "name": "URL Analyzer",
    "category": "web-security",
    "description": "Parse and analyze URL components including protocol, hostname, port, path, query parameters, and fragment. Detects potential security issues in URLs.",
    "shortDescription": "Parse and analyze URL components",
    "tags": [
      "url",
      "parse",
      "analyze",
      "web",
      "security"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": true,
    "inputs": [
      {
        "id": "url",
        "label": "URL",
        "type": "url",
        "placeholder": "https://example.com/path?key=value#section",
        "required": true
      }
    ]
  },
  {
    "id": "csp-generator",
    "slug": "csp-generator",
    "name": "CSP Generator",
    "category": "web-security",
    "description": "Generate Content Security Policy headers with a visual builder. Select allowed sources for scripts, styles, images, and other resources.",
    "shortDescription": "Build Content Security Policy headers",
    "tags": [
      "csp",
      "content-security-policy",
      "header",
      "security",
      "xss"
    ],
    "difficulty": "intermediate",
    "executionType": "client",
    "isFeatured": false,
    "inputs": [
      {
        "id": "defaultSrc",
        "label": "default-src",
        "type": "text",
        "placeholder": "'self'",
        "defaultValue": "'self'"
      },
      {
        "id": "scriptSrc",
        "label": "script-src",
        "type": "text",
        "placeholder": "'self' https://cdn.example.com",
        "defaultValue": "'self'"
      },
      {
        "id": "styleSrc",
        "label": "style-src",
        "type": "text",
        "placeholder": "'self' 'unsafe-inline'",
        "defaultValue": "'self' 'unsafe-inline'"
      },
      {
        "id": "imgSrc",
        "label": "img-src",
        "type": "text",
        "placeholder": "'self' data: https:",
        "defaultValue": "'self' data:"
      },
      {
        "id": "fontSrc",
        "label": "font-src",
        "type": "text",
        "placeholder": "'self' https://fonts.gstatic.com",
        "defaultValue": "'self'"
      },
      {
        "id": "connectSrc",
        "label": "connect-src",
        "type": "text",
        "placeholder": "'self'",
        "defaultValue": "'self'"
      },
      {
        "id": "frameSrc",
        "label": "frame-src",
        "type": "text",
        "placeholder": "'none'",
        "defaultValue": "'none'"
      },
      {
        "id": "objectSrc",
        "label": "object-src",
        "type": "text",
        "placeholder": "'none'",
        "defaultValue": "'none'"
      },
      {
        "id": "upgradeInsecure",
        "label": "Upgrade Insecure Requests",
        "type": "checkbox",
        "defaultValue": true
      },
      {
        "id": "blockMixed",
        "label": "Block All Mixed Content (legacy)",
        "type": "checkbox",
        "defaultValue": false
      }
    ]
  },
  {
    "id": "http-header-checker",
    "slug": "http-header-checker",
    "name": "HTTP Header Checker",
    "category": "web-security",
    "description": "Analyze HTTP headers of any website in real-time. Detects active response headers, evaluates missing security headers, and scores overall safety configuration.",
    "shortDescription": "Audit response and security headers",
    "tags": [
      "headers",
      "http",
      "security-headers",
      "audit",
      "csp"
    ],
    "difficulty": "intermediate",
    "executionType": "server",
    "isFeatured": true,
    "inputs": [
      {
        "id": "url",
        "label": "URL or Hostname",
        "type": "text",
        "placeholder": "e.g., github.com",
        "required": true
      }
    ]
  },
  {
    "id": "ssl-checker",
    "slug": "ssl-checker",
    "name": "SSL/TLS Cryptographic Auditor",
    "category": "web-security",
    "description": "Inspect a server's active SSL/TLS configuration, certificate attributes, negotiated protocol version, and cryptographic cipher. Evaluates trust, cipher safety, signature strength, and overall compliance.",
    "shortDescription": "Audit SSL/TLS certificate and connection security",
    "tags": [
      "ssl",
      "tls",
      "certificate",
      "https",
      "expiry",
      "audit",
      "cryptography"
    ],
    "difficulty": "intermediate",
    "executionType": "server",
    "isFeatured": true,
    "inputs": [
      {
        "id": "hostname",
        "label": "Hostname or URL",
        "type": "text",
        "placeholder": "e.g., google.com",
        "required": true
      }
    ]
  },
  {
    "id": "cors-checker",
    "slug": "cors-checker",
    "name": "CORS Policy Checker",
    "category": "web-security",
    "description": "Evaluate Cross-Origin Resource Sharing configuration of a target URL. Probes reflected origins, wildcards, credentials support, and checks for potential hijacking flaws.",
    "shortDescription": "Audit CORS policy configurations",
    "tags": [
      "cors",
      "origin",
      "credentials",
      "api",
      "vulnerability"
    ],
    "difficulty": "intermediate",
    "executionType": "server",
    "isFeatured": false,
    "inputs": [
      {
        "id": "url",
        "label": "Target URL",
        "type": "text",
        "placeholder": "e.g., https://api.github.com",
        "required": true
      }
    ]
  },
  {
    "id": "robots-txt-viewer",
    "slug": "robots-txt-viewer",
    "name": "robots.txt Viewer",
    "category": "web-security",
    "description": "Download and view the robots.txt file of any website to reveal hidden administration directories, crawl rules, sitemaps, and bot instructions.",
    "shortDescription": "Fetch and view robots.txt crawl rules",
    "tags": [
      "robots",
      "crawl",
      "admin",
      "sitemap",
      "recon"
    ],
    "difficulty": "beginner",
    "executionType": "server",
    "isFeatured": false,
    "inputs": [
      {
        "id": "url",
        "label": "Website URL",
        "type": "text",
        "placeholder": "e.g., google.com",
        "required": true
      }
    ]
  },
  {
    "id": "security-txt-checker",
    "slug": "security-txt-checker",
    "name": "security.txt Checker",
    "category": "web-security",
    "description": "Probe a domain for the presence of a security.txt file (RFC 9116) at standard paths. Parses security contact info, encryption keys, and policy guidelines.",
    "shortDescription": "Fetch and parse security.txt contact info",
    "tags": [
      "security.txt",
      "rfc9116",
      "contact",
      "vulnerability",
      "disclosure"
    ],
    "difficulty": "beginner",
    "executionType": "server",
    "isFeatured": false,
    "inputs": [
      {
        "id": "url",
        "label": "Domain or URL",
        "type": "text",
        "placeholder": "e.g., google.com",
        "required": true
      }
    ]
  },
  {
    "id": "dns-lookup",
    "slug": "dns-lookup",
    "name": "DNS Lookup",
    "category": "dns",
    "description": "Perform real-time DNS queries against a target domain. Retrieves active A, AAAA, MX, TXT, NS, CNAME, CAA, SOA, and Reverse DNS (PTR) records directly from authoritative servers.",
    "shortDescription": "Lookup active DNS records",
    "tags": [
      "dns",
      "lookup",
      "records",
      "domain",
      "mx",
      "txt"
    ],
    "difficulty": "beginner",
    "executionType": "server",
    "isFeatured": true,
    "inputs": [
      {
        "id": "hostname",
        "label": "Domain or IP Address",
        "type": "text",
        "placeholder": "e.g., google.com or 8.8.8.8",
        "required": true
      }
    ]
  },
  {
    "id": "email-auth-audit",
    "slug": "email-auth-audit",
    "name": "Email Authentication Audit",
    "category": "dns",
    "description": "Audit SPF (including RFC 7208 10-lookup limit), DMARC policy enforcement, common DKIM selectors, MTA-STS, and BIMI DNS controls for a domain.",
    "shortDescription": "Audit SPF, DMARC, DKIM, MTA-STS, and BIMI",
    "tags": [
      "email",
      "spf",
      "dmarc",
      "dkim",
      "mta-sts",
      "bimi",
      "dns",
      "spoofing"
    ],
    "difficulty": "intermediate",
    "executionType": "server",
    "isFeatured": true,
    "inputs": [
      {
        "id": "hostname",
        "label": "Domain Name",
        "type": "text",
        "placeholder": "e.g., example.com",
        "required": true
      }
    ]
  },
  {
    "id": "dns-over-https",
    "slug": "dns-over-https",
    "name": "DNS over HTTPS Lookup",
    "category": "dns",
    "description": "Query Google Public DNS over HTTPS with DNSSEC validation details. Useful when you want resolver output from a public DoH API instead of the local server resolver.",
    "shortDescription": "Query Google Public DNS DoH records",
    "tags": [
      "dns",
      "doh",
      "google",
      "dnssec",
      "records"
    ],
    "difficulty": "beginner",
    "executionType": "server",
    "isFeatured": false,
    "inputs": [
      {
        "id": "hostname",
        "label": "Domain Name",
        "type": "text",
        "placeholder": "e.g., example.com",
        "required": true
      },
      {
        "id": "type",
        "label": "Record Type",
        "type": "select",
        "defaultValue": "",
        "options": [
          {
            "label": "All common records",
            "value": ""
          },
          {
            "label": "A",
            "value": "A"
          },
          {
            "label": "AAAA",
            "value": "AAAA"
          },
          {
            "label": "MX",
            "value": "MX"
          },
          {
            "label": "TXT",
            "value": "TXT"
          },
          {
            "label": "NS",
            "value": "NS"
          },
          {
            "label": "CNAME",
            "value": "CNAME"
          },
          {
            "label": "CAA",
            "value": "CAA"
          }
        ]
      }
    ]
  },
  {
    "id": "dns-propagation-check",
    "slug": "dns-propagation-check",
    "name": "DNS Propagation Checker",
    "category": "dns",
    "description": "Compare DNS answers and DNSSEC status across Local, Google Public DNS, Cloudflare (1.1.1.1), and Quad9 (9.9.9.9) over HTTPS to detect propagation lag or split-horizon discrepancies.",
    "shortDescription": "Compare DNS propagation across multiple DoH resolvers",
    "tags": [
      "dns",
      "propagation",
      "doh",
      "cloudflare",
      "google",
      "quad9",
      "dnssec"
    ],
    "difficulty": "beginner",
    "executionType": "server",
    "isFeatured": false,
    "inputs": [
      {
        "id": "hostname",
        "label": "Domain Name",
        "type": "text",
        "placeholder": "e.g., example.com",
        "required": true
      },
      {
        "id": "type",
        "label": "Record Type",
        "type": "select",
        "defaultValue": "A",
        "options": [
          { "label": "A", "value": "A" },
          { "label": "AAAA", "value": "AAAA" },
          { "label": "MX", "value": "MX" },
          { "label": "TXT", "value": "TXT" },
          { "label": "NS", "value": "NS" },
          { "label": "CNAME", "value": "CNAME" },
          { "label": "CAA", "value": "CAA" }
        ]
      }
    ]
  },
  {
    "id": "fcrdns-check",
    "slug": "fcrdns-check",
    "name": "Forward-Confirmed Reverse DNS (FCrDNS)",
    "category": "dns",
    "description": "Verify Forward-Confirmed Reverse DNS (FCrDNS) by resolving PTR records for an IP or host and checking that those PTR hostnames resolve back to the original IP address.",
    "shortDescription": "Verify PTR and forward A/AAAA confirmation",
    "tags": [
      "fcrdns",
      "ptr",
      "rdns",
      "reverse-dns",
      "dns",
      "mail"
    ],
    "difficulty": "intermediate",
    "executionType": "server",
    "isFeatured": false,
    "inputs": [
      {
        "id": "hostname",
        "label": "IP Address or Domain",
        "type": "text",
        "placeholder": "e.g., 8.8.8.8 or dns.google",
        "required": true
      }
    ]
  },
  {
    "id": "whois-lookup",
    "slug": "whois-lookup",
    "name": "RDAP / WHOIS Domain Lookup",
    "category": "dns",
    "description": "Query RDAP registration data for a domain, IPv4/IPv6 address, or ASN to retrieve registrar, status, event dates, name servers, and raw registration metadata.",
    "shortDescription": "Query RDAP registration details",
    "tags": [
      "rdap",
      "whois",
      "registrar",
      "domain",
      "ip",
      "asn",
      "expiry",
      "owner"
    ],
    "difficulty": "beginner",
    "executionType": "server",
    "isFeatured": false,
    "inputs": [
      {
        "id": "hostname",
        "label": "Domain Name, IP, or ASN",
        "type": "text",
        "placeholder": "e.g., example.com, 8.8.8.8, or AS15169",
        "required": true
      }
    ]
  },
  {
    "id": "cidr-calculator",
    "slug": "cidr-calculator",
    "name": "CIDR Calculator",
    "category": "network",
    "description": "Calculate IP address ranges, subnet masks, and host counts from CIDR notation. Supports both IPv4 and IPv6 CIDR blocks.",
    "shortDescription": "Calculate IP ranges from CIDR notation",
    "tags": [
      "cidr",
      "ip",
      "subnet",
      "network",
      "range"
    ],
    "difficulty": "intermediate",
    "executionType": "client",
    "isFeatured": false,
    "inputs": [
      {
        "id": "cidr",
        "label": "CIDR Block",
        "type": "text",
        "placeholder": "192.168.1.0/24",
        "required": true
      }
    ]
  },
  {
    "id": "subnet-calculator",
    "slug": "subnet-calculator",
    "name": "Subnet Calculator",
    "category": "network",
    "description": "Calculate subnet information from an IP address and subnet mask or prefix length. Determine network address, broadcast, usable range, and wildcard mask.",
    "shortDescription": "Calculate subnet details from IP and mask",
    "tags": [
      "subnet",
      "ip",
      "mask",
      "network",
      "wildcard"
    ],
    "difficulty": "intermediate",
    "executionType": "client",
    "isFeatured": false,
    "inputs": [
      {
        "id": "ip",
        "label": "IP Address",
        "type": "text",
        "placeholder": "192.168.1.100",
        "required": true
      },
      {
        "id": "mask",
        "label": "Subnet Mask or Prefix",
        "type": "text",
        "placeholder": "255.255.255.0 or /24",
        "required": true
      }
    ]
  },
  {
    "id": "common-ports",
    "slug": "common-ports",
    "name": "Common Port Reference",
    "category": "network",
    "description": "Quick reference for common network ports and their associated services. Search by port number or service name.",
    "shortDescription": "Reference guide for common network ports",
    "tags": [
      "port",
      "tcp",
      "udp",
      "service",
      "reference",
      "network"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": false,
    "inputs": [
      {
        "id": "search",
        "label": "Search Port or Service",
        "type": "text",
        "placeholder": "e.g., 443, ssh, http...",
        "helperText": "Leave empty to show all common ports"
      }
    ]
  },
  {
    "id": "ip-lookup",
    "slug": "ip-lookup",
    "name": "IP Geolocation & ASN Lookup",
    "category": "network",
    "description": "Lookup geographical location, ISP, ASN/BGP routing (RIPEstat RPKI), open ports and CVEs (Shodan InternetDB), and optional threat intelligence for any public IPv4/IPv6 address or domain.",
    "shortDescription": "Locate and identify IP/domain routing & exposure",
    "tags": [
      "ip",
      "geolocation",
      "geo",
      "isp",
      "asn",
      "bgp",
      "rpki",
      "shodan",
      "network"
    ],
    "difficulty": "beginner",
    "executionType": "server",
    "isFeatured": true,
    "inputs": [
      {
        "id": "ipOrDomain",
        "label": "IP Address or Domain",
        "type": "text",
        "placeholder": "e.g., 8.8.8.8 or google.com",
        "required": true
      }
    ]
  },
  {
    "id": "ip-reputation-check",
    "slug": "ip-reputation-check",
    "name": "IP & Indicator Reputation Check",
    "category": "network",
    "description": "Query configured threat-intelligence reputation providers (VirusTotal, AbuseIPDB, URLhaus, AlienVault OTX, GreyNoise) for an explicit verdict on an IP, domain, URL, or file hash.",
    "shortDescription": "Check IP, domain, URL, or hash reputation",
    "tags": [
      "reputation",
      "threat-intel",
      "ip",
      "virustotal",
      "abuseipdb",
      "urlhaus",
      "otx",
      "greynoise"
    ],
    "difficulty": "intermediate",
    "executionType": "server",
    "isFeatured": false,
    "inputs": [
      {
        "id": "indicator",
        "label": "IP, Domain, URL, or Hash",
        "type": "text",
        "placeholder": "e.g., 8.8.8.8, example.com, or SHA-256 hash",
        "required": true
      },
      {
        "id": "type",
        "label": "Indicator Type",
        "type": "select",
        "defaultValue": "auto",
        "options": [
          { "label": "Auto-detect", "value": "auto" },
          { "label": "IP Address", "value": "ip" },
          { "label": "Domain", "value": "domain" },
          { "label": "URL", "value": "url" },
          { "label": "Hash (MD5 / SHA-1 / SHA-256)", "value": "hash" }
        ]
      }
    ]
  },
  {
    "id": "base64",
    "slug": "base64",
    "name": "Base64 Encoder/Decoder",
    "category": "encoding",
    "description": "Encode text to Base64 format or decode Base64 strings back to plain text. Base64 is commonly used in data transmission, email encoding, and embedding binary data in text-based formats like JSON and XML.",
    "shortDescription": "Encode and decode Base64 strings",
    "tags": [
      "base64",
      "encode",
      "decode",
      "encoding",
      "ctf"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": true,
    "inputs": [
      {
        "id": "input",
        "label": "Input",
        "type": "textarea",
        "placeholder": "Enter text to encode or Base64 to decode...",
        "required": true
      },
      {
        "id": "mode",
        "label": "Mode",
        "type": "select",
        "defaultValue": "encode",
        "options": [
          {
            "label": "Encode",
            "value": "encode"
          },
          {
            "label": "Decode",
            "value": "decode"
          }
        ]
      }
    ]
  },
  {
    "id": "url-encoder",
    "slug": "url-encoder",
    "name": "URL Encoder/Decoder",
    "category": "encoding",
    "description": "Encode special characters in URLs using percent-encoding or decode percent-encoded URLs back to readable text. Essential for handling query parameters and special characters in web development.",
    "shortDescription": "Encode and decode URL components",
    "tags": [
      "url",
      "encode",
      "decode",
      "percent-encoding",
      "web"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": false,
    "inputs": [
      {
        "id": "input",
        "label": "Input",
        "type": "textarea",
        "placeholder": "Enter URL or text to encode/decode...",
        "required": true
      },
      {
        "id": "mode",
        "label": "Mode",
        "type": "select",
        "defaultValue": "encode",
        "options": [
          {
            "label": "Encode",
            "value": "encode"
          },
          {
            "label": "Decode",
            "value": "decode"
          },
          {
            "label": "Encode Component",
            "value": "encodeComponent"
          },
          {
            "label": "Decode Component",
            "value": "decodeComponent"
          }
        ]
      }
    ]
  },
  {
    "id": "html-entity",
    "slug": "html-entity",
    "name": "HTML Entity Encoder/Decoder",
    "category": "encoding",
    "description": "Convert special HTML characters to their entity equivalents or decode HTML entities back to readable characters. Important for XSS prevention and proper HTML rendering.",
    "shortDescription": "Encode and decode HTML entities",
    "tags": [
      "html",
      "entity",
      "encode",
      "decode",
      "xss"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": false,
    "inputs": [
      {
        "id": "input",
        "label": "Input",
        "type": "textarea",
        "placeholder": "Enter HTML or text...",
        "required": true
      },
      {
        "id": "mode",
        "label": "Mode",
        "type": "select",
        "defaultValue": "encode",
        "options": [
          {
            "label": "Encode",
            "value": "encode"
          },
          {
            "label": "Decode",
            "value": "decode"
          }
        ]
      }
    ]
  },
  {
    "id": "hex-converter",
    "slug": "hex-converter",
    "name": "Hex Encoder/Decoder",
    "category": "encoding",
    "description": "Convert text to hexadecimal representation or decode hex strings back to text. Commonly used in binary analysis, cryptography, and low-level data inspection.",
    "shortDescription": "Convert between text and hexadecimal",
    "tags": [
      "hex",
      "hexadecimal",
      "encode",
      "decode",
      "binary"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": false,
    "inputs": [
      {
        "id": "input",
        "label": "Input",
        "type": "textarea",
        "placeholder": "Enter text or hex string...",
        "required": true
      },
      {
        "id": "mode",
        "label": "Mode",
        "type": "select",
        "defaultValue": "encode",
        "options": [
          {
            "label": "Text → Hex",
            "value": "encode"
          },
          {
            "label": "Hex → Text",
            "value": "decode"
          }
        ]
      },
      {
        "id": "separator",
        "label": "Separator",
        "type": "select",
        "defaultValue": " ",
        "options": [
          {
            "label": "Space",
            "value": " "
          },
          {
            "label": "None",
            "value": ""
          },
          {
            "label": "Colon",
            "value": ":"
          },
          {
            "label": "0x prefix",
            "value": "0x"
          }
        ]
      }
    ]
  },
  {
    "id": "binary-converter",
    "slug": "binary-converter",
    "name": "Binary Encoder/Decoder",
    "category": "encoding",
    "description": "Convert text to binary (8-bit) representation or decode binary strings back to text. Useful for understanding data at the bit level.",
    "shortDescription": "Convert between text and binary",
    "tags": [
      "binary",
      "encode",
      "decode",
      "bits",
      "ctf"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": false,
    "inputs": [
      {
        "id": "input",
        "label": "Input",
        "type": "textarea",
        "placeholder": "Enter text or binary string...",
        "required": true
      },
      {
        "id": "mode",
        "label": "Mode",
        "type": "select",
        "defaultValue": "encode",
        "options": [
          {
            "label": "Text → Binary",
            "value": "encode"
          },
          {
            "label": "Binary → Text",
            "value": "decode"
          }
        ]
      }
    ]
  },
  {
    "id": "unicode-converter",
    "slug": "unicode-converter",
    "name": "Unicode Converter",
    "category": "encoding",
    "description": "Convert text to Unicode code points (U+XXXX format) or convert code points back to text characters.",
    "shortDescription": "Convert between text and Unicode code points",
    "tags": [
      "unicode",
      "codepoint",
      "utf",
      "convert"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": false,
    "inputs": [
      {
        "id": "input",
        "label": "Input",
        "type": "textarea",
        "placeholder": "Enter text or Unicode code points (U+0041)...",
        "required": true
      },
      {
        "id": "mode",
        "label": "Mode",
        "type": "select",
        "defaultValue": "encode",
        "options": [
          {
            "label": "Text → Unicode",
            "value": "encode"
          },
          {
            "label": "Unicode → Text",
            "value": "decode"
          }
        ]
      }
    ]
  },
  {
    "id": "rot13",
    "slug": "rot13",
    "name": "ROT13",
    "category": "encoding",
    "description": "Apply ROT13 substitution cipher which rotates each letter 13 positions in the alphabet. ROT13 is its own inverse — applying it twice returns the original text. Commonly used in CTF challenges.",
    "shortDescription": "ROT13 substitution cipher",
    "tags": [
      "rot13",
      "cipher",
      "ctf",
      "substitution",
      "rotate"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": false,
    "inputs": [
      {
        "id": "input",
        "label": "Input",
        "type": "textarea",
        "placeholder": "Enter text to apply ROT13...",
        "required": true
      }
    ]
  },
  {
    "id": "caesar-cipher",
    "slug": "caesar-cipher",
    "name": "Caesar Cipher",
    "category": "encoding",
    "description": "Encrypt or decrypt text using the Caesar cipher with a configurable shift value. The Caesar cipher is one of the oldest known ciphers, shifting each letter by a fixed number of positions.",
    "shortDescription": "Caesar cipher with variable shift",
    "tags": [
      "caesar",
      "cipher",
      "shift",
      "ctf",
      "encrypt",
      "decrypt"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": false,
    "inputs": [
      {
        "id": "input",
        "label": "Input",
        "type": "textarea",
        "placeholder": "Enter text...",
        "required": true
      },
      {
        "id": "shift",
        "label": "Shift",
        "type": "number",
        "defaultValue": 3,
        "helperText": "Number of positions to shift (1-25)"
      },
      {
        "id": "mode",
        "label": "Mode",
        "type": "select",
        "defaultValue": "encrypt",
        "options": [
          {
            "label": "Encrypt",
            "value": "encrypt"
          },
          {
            "label": "Decrypt",
            "value": "decrypt"
          },
          {
            "label": "Brute Force All",
            "value": "bruteforce"
          }
        ]
      }
    ]
  },
  {
    "id": "jwt-decoder",
    "slug": "jwt-decoder",
    "name": "JWT Inspector",
    "category": "encoding",
    "description": "Strictly inspect JWT structure, claims, time boundaries, algorithm risks, and optional HS/RS/PS/ES signatures without treating decoded tokens as verified.",
    "shortDescription": "Inspect JWT claims and optional signatures",
    "tags": [
      "jwt",
      "token",
      "decode",
      "json",
      "auth",
      "bearer"
    ],
    "difficulty": "intermediate",
    "executionType": "client",
    "isFeatured": true,
    "persistHistory": false,
    "inputs": [
      {
        "id": "token",
        "label": "JWT Token",
        "type": "textarea",
        "placeholder": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
        "required": true
      },
      {
        "id": "clockSkew",
        "label": "Clock Skew (seconds)",
        "type": "number",
        "defaultValue": 60,
        "helperText": "Allowed clock difference (0-3600 seconds)"
      },
      {
        "id": "secret",
        "label": "Optional HMAC Secret",
        "type": "password",
        "placeholder": "Used only for HS256/384/512 verification"
      },
      {
        "id": "publicKey",
        "label": "Optional Public Key (SPKI PEM)",
        "type": "textarea",
        "placeholder": "-----BEGIN PUBLIC KEY-----"
      },
      {
        "id": "jwks",
        "label": "Optional JWKS JSON",
        "type": "textarea",
        "placeholder": "{\"keys\":[...]}"
      }
    ]
  },
  {
    "id": "morse-code",
    "slug": "morse-code",
    "name": "Morse Code Translator",
    "category": "ctf",
    "description": "Convert text to Morse code or decode Morse code back to text. Uses dots (.) and dashes (-) with space-separated characters and slash-separated words.",
    "shortDescription": "Encode and decode Morse code",
    "tags": [
      "morse",
      "code",
      "ctf",
      "dots",
      "dashes"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": false,
    "inputs": [
      {
        "id": "input",
        "label": "Input",
        "type": "textarea",
        "placeholder": "Enter text or Morse code (.- / -...)...",
        "required": true
      },
      {
        "id": "mode",
        "label": "Mode",
        "type": "select",
        "defaultValue": "encode",
        "options": [
          {
            "label": "Text → Morse",
            "value": "encode"
          },
          {
            "label": "Morse → Text",
            "value": "decode"
          }
        ]
      }
    ]
  },
  {
    "id": "hash-generator",
    "slug": "hash-generator",
    "name": "Text Hash Generator",
    "category": "hashing",
    "description": "Generate MD5, SHA-1, SHA-256, or SHA-512 hashes from text input. Pick the algorithm once instead of switching between separate generator tools.",
    "shortDescription": "Generate MD5, SHA-1, SHA-256, or SHA-512 text hashes",
    "tags": [
      "hash",
      "md5",
      "sha1",
      "sha256",
      "sha512",
      "checksum",
      "digest"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": true,
    "inputs": [
      {
        "id": "input",
        "label": "Input Text",
        "type": "textarea",
        "placeholder": "Enter text to hash...",
        "required": true
      },
      {
        "id": "algorithm",
        "label": "Algorithm",
        "type": "select",
        "defaultValue": "SHA-256",
        "options": [
          {
            "label": "SHA-256 (recommended)",
            "value": "SHA-256"
          },
          {
            "label": "SHA-512",
            "value": "SHA-512"
          },
          {
            "label": "SHA-1 (legacy)",
            "value": "SHA-1"
          },
          {
            "label": "MD5 (legacy)",
            "value": "MD5"
          }
        ]
      }
    ]
  },
  {
    "id": "hmac-generator",
    "slug": "hmac-generator",
    "name": "HMAC Generator",
    "category": "hashing",
    "description": "Generate Hash-based Message Authentication Code (HMAC) using a secret key. Supports SHA-256 and SHA-512 algorithms.",
    "shortDescription": "Generate HMAC with a secret key",
    "tags": [
      "hmac",
      "hash",
      "mac",
      "authentication",
      "sha256"
    ],
    "difficulty": "intermediate",
    "executionType": "client",
    "isFeatured": false,
    "persistHistory": false,
    "inputs": [
      {
        "id": "message",
        "label": "Message",
        "type": "textarea",
        "placeholder": "Enter message...",
        "required": true
      },
      {
        "id": "key",
        "label": "Secret Key",
        "type": "password",
        "placeholder": "Enter secret key...",
        "required": true
      },
      {
        "id": "algorithm",
        "label": "Algorithm",
        "type": "select",
        "defaultValue": "SHA-256",
        "options": [
          {
            "label": "SHA-256",
            "value": "SHA-256"
          },
          {
            "label": "SHA-512",
            "value": "SHA-512"
          }
        ]
      }
    ]
  },
  {
    "id": "uuid-generator",
    "slug": "uuid-generator",
    "name": "UUID Generator",
    "category": "hashing",
    "description": "Generate random UUID v4 (Universally Unique Identifier). Generate single or multiple UUIDs with various format options.",
    "shortDescription": "Generate random UUID v4",
    "tags": [
      "uuid",
      "guid",
      "random",
      "unique",
      "identifier"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": false,
    "inputs": [
      {
        "id": "count",
        "label": "Count",
        "type": "number",
        "defaultValue": 1,
        "helperText": "Number of UUIDs (1-100)"
      },
      {
        "id": "uppercase",
        "label": "Uppercase",
        "type": "checkbox",
        "defaultValue": false
      },
      {
        "id": "noDashes",
        "label": "No Dashes",
        "type": "checkbox",
        "defaultValue": false
      }
    ]
  },
  {
    "id": "password-generator",
    "slug": "password-generator",
    "name": "Password Generator",
    "category": "hashing",
    "description": "Generate cryptographically secure passwords or multi-word passphrases without modulo bias.",
    "shortDescription": "Generate secure passwords and passphrases",
    "tags": [
      "password",
      "passphrase",
      "random",
      "secure",
      "generator"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": true,
    "persistHistory": false,
    "inputs": [
      {
        "id": "mode",
        "label": "Generator Mode",
        "type": "select",
        "defaultValue": "password",
        "options": [
          {
            "label": "Random Password",
            "value": "password"
          },
          {
            "label": "Passphrase",
            "value": "passphrase"
          }
        ]
      },
      {
        "id": "length",
        "label": "Length",
        "type": "number",
        "defaultValue": 16,
        "helperText": "Password length (8-128)"
      },
      {
        "id": "count",
        "label": "Count",
        "type": "number",
        "defaultValue": 5,
        "helperText": "Number of passwords (1-20)"
      },
      {
        "id": "uppercase",
        "label": "Include Uppercase (A-Z)",
        "type": "checkbox",
        "defaultValue": true
      },
      {
        "id": "lowercase",
        "label": "Include Lowercase (a-z)",
        "type": "checkbox",
        "defaultValue": true
      },
      {
        "id": "numbers",
        "label": "Include Numbers (0-9)",
        "type": "checkbox",
        "defaultValue": true
      },
      {
        "id": "symbols",
        "label": "Include Symbols (!@#$...)",
        "type": "checkbox",
        "defaultValue": true
      },
      {
        "id": "wordCount",
        "label": "Passphrase Word Count",
        "type": "number",
        "defaultValue": 5,
        "helperText": "Passphrase words (4-12)"
      },
      {
        "id": "separator",
        "label": "Passphrase Separator",
        "type": "select",
        "defaultValue": "-",
        "options": [
          {
            "label": "Hyphen (-)",
            "value": "-"
          },
          {
            "label": "Space",
            "value": " "
          },
          {
            "label": "Period (.)",
            "value": "."
          },
          {
            "label": "Underscore (_)",
            "value": "_"
          }
        ]
      },
      {
        "id": "capitalizeWords",
        "label": "Capitalize Passphrase Words",
        "type": "checkbox",
        "defaultValue": false
      },
      {
        "id": "includePassphraseNumber",
        "label": "Include Random Number",
        "type": "checkbox",
        "defaultValue": true
      }
    ]
  },
  {
    "id": "password-strength",
    "slug": "password-strength",
    "name": "Password Strength Checker",
    "category": "hashing",
    "description": "Estimate password resistance with zxcvbn-ts, pattern feedback, crack-time estimates, and optional HIBP breach status.",
    "shortDescription": "Estimate password strength and breach status",
    "tags": [
      "password",
      "strength",
      "security",
      "entropy",
      "audit"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": false,
    "persistHistory": false,
    "inputs": [
      {
        "id": "password",
        "label": "Password",
        "type": "password",
        "placeholder": "Enter password to analyze...",
        "required": true
      },
      {
        "id": "checkBreach",
        "label": "Check HIBP breach status using prefix-only k-anonymity",
        "type": "checkbox",
        "defaultValue": false,
        "helperText": "Optional. Only the first five SHA-1 characters leave the browser."
      }
    ]
  },
  {
    "id": "pwned-password",
    "slug": "pwned-password",
    "name": "Pwned Password Checker",
    "category": "hashing",
    "description": "Check whether a password appears in the Have I Been Pwned Pwned Passwords corpus using k-anonymity. The plain password is hashed in the browser; CyberKit sends only the first 5 SHA-1 hash characters to HIBP.",
    "shortDescription": "Check password exposure via HIBP range API",
    "tags": [
      "password",
      "pwned",
      "hibp",
      "breach",
      "leak",
      "k-anonymity"
    ],
    "difficulty": "beginner",
    "executionType": "server",
    "isFeatured": true,
    "persistHistory": false,
    "inputs": [
      {
        "id": "password",
        "label": "Password",
        "type": "password",
        "placeholder": "Enter password to check...",
        "required": true,
        "helperText": "The password is SHA-1 hashed locally. Only the first five hash characters are sent; suffix matching stays in this browser."
      }
    ]
  },
  {
    "id": "hash-identifier",
    "slug": "hash-identifier",
    "name": "Hash Identifier",
    "category": "hashing",
    "description": "Identify the type of a hash based on its format, length, and character set. Supports MD5, SHA-1, SHA-256, SHA-512, bcrypt, Argon2, PBKDF2, scrypt, SRI, and more.",
    "shortDescription": "Identify hash algorithm from hash string",
    "tags": [
      "hash",
      "identify",
      "detect",
      "algorithm",
      "ctf"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": false,
    "inputs": [
      {
        "id": "hash",
        "label": "Hash",
        "type": "text",
        "placeholder": "Enter hash to identify...",
        "required": true
      }
    ]
  },
  {
    "id": "file-hash",
    "slug": "file-hash",
    "name": "File Hash Calculator",
    "category": "hashing",
    "description": "Calculate cryptographic hashes (MD5, SHA-1, SHA-256, SHA-512) of uploaded files. Useful for verifying file integrity and detecting modifications.",
    "shortDescription": "Calculate hash checksums for files",
    "tags": [
      "file",
      "hash",
      "checksum",
      "sha256",
      "integrity"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": false,
    "persistHistory": false,
    "inputs": [
      {
        "id": "file",
        "label": "File",
        "type": "file",
        "required": true
      }
    ]
  },
  {
    "id": "random-string",
    "slug": "random-string",
    "name": "Random String Generator",
    "category": "hashing",
    "description": "Generate random strings with configurable length and character sets. Useful for API keys, tokens, and test data.",
    "shortDescription": "Generate random strings and tokens",
    "tags": [
      "random",
      "string",
      "token",
      "key",
      "generator"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": false,
    "persistHistory": false,
    "inputs": [
      {
        "id": "length",
        "label": "Length",
        "type": "number",
        "defaultValue": 32
      },
      {
        "id": "count",
        "label": "Count",
        "type": "number",
        "defaultValue": 5
      },
      {
        "id": "charset",
        "label": "Character Set",
        "type": "select",
        "defaultValue": "alphanumeric",
        "options": [
          {
            "label": "Alphanumeric",
            "value": "alphanumeric"
          },
          {
            "label": "Hex",
            "value": "hex"
          },
          {
            "label": "Alphabetic",
            "value": "alpha"
          },
          {
            "label": "Numeric",
            "value": "numeric"
          },
          {
            "label": "All printable",
            "value": "all"
          }
        ]
      }
    ]
  },
  {
    "id": "exif-viewer",
    "slug": "exif-viewer",
    "name": "EXIF Metadata Viewer",
    "category": "forensics",
    "description": "Extract local file metadata, hashes, and EXIF details from images without uploading them.",
    "shortDescription": "Extract EXIF and file metadata from images",
    "tags": [
      "exif",
      "metadata",
      "image",
      "gps",
      "forensics"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": false,
    "persistHistory": false,
    "inputs": [
      {
        "id": "file",
        "label": "Image File",
        "type": "file",
        "required": true,
        "helperText": "Processed locally in your browser. Maximum 15 MB."
      }
    ]
  },
  {
    "id": "file-signature",
    "slug": "file-signature",
    "name": "File Type & Signature Checker",
    "category": "forensics",
    "description": "Compare extension, declared MIME type, magic-byte detection, and integrity hashes for a local file.",
    "shortDescription": "Check file type, magic bytes, and hashes",
    "tags": [
      "mime",
      "magic",
      "bytes",
      "hex",
      "file",
      "type",
      "forensics"
    ],
    "difficulty": "intermediate",
    "executionType": "client",
    "isFeatured": false,
    "persistHistory": false,
    "inputs": [
      {
        "id": "file",
        "label": "File",
        "type": "file",
        "required": true,
        "helperText": "Processed locally in your browser. Maximum 15 MB."
      }
    ]
  },
  {
    "id": "string-extractor",
    "slug": "string-extractor",
    "name": "String Extractor",
    "category": "forensics",
    "description": "Extract printable strings, embedded URLs, hashes, and other IOCs from local files.",
    "shortDescription": "Extract strings and embedded IOCs from files",
    "tags": [
      "strings",
      "extract",
      "binary",
      "forensics"
    ],
    "difficulty": "intermediate",
    "executionType": "client",
    "isFeatured": false,
    "persistHistory": false,
    "inputs": [
      {
        "id": "file",
        "label": "File",
        "type": "file",
        "required": true,
        "helperText": "Processed locally in your browser. Maximum 15 MB."
      }
    ]
  },
  {
    "id": "ioc-extractor",
    "slug": "ioc-extractor",
    "name": "IOC Extractor",
    "category": "forensics",
    "description": "Extract and validate local IOC candidates from text or files, including defanged IPs, domains, URLs, emails, and hashes.",
    "shortDescription": "Extract and validate IOCs locally",
    "tags": [
      "ioc",
      "indicator",
      "threat",
      "ip",
      "hash"
    ],
    "difficulty": "intermediate",
    "executionType": "client",
    "isFeatured": false,
    "persistHistory": false,
    "inputs": [
      {
        "id": "input",
        "label": "Text / Logs",
        "type": "textarea",
        "placeholder": "Paste logs, alert text, or decoded strings..."
      },
      {
        "id": "file",
        "label": "Optional File",
        "type": "file",
        "helperText": "Optional local file. Strings and metadata are scanned locally without upload."
      },
      {
        "id": "enableEnrichment",
        "label": "Explicitly allow provider enrichment",
        "type": "checkbox",
        "defaultValue": false,
        "helperText": "Disabled by default. When enabled, validated IP, domain, URL, and hash indicators are sent through the CyberKit backend to the configured reputation providers (VirusTotal, AbuseIPDB, URLhaus, AlienVault OTX, GreyNoise). Nothing is sent while this is off."
      }
    ]
  },
  {
    "id": "email-format",
    "slug": "email-format",
    "name": "Email Format Checker",
    "category": "osint",
    "description": "Validate email address format and extract components. Check for common disposable email providers.",
    "shortDescription": "Validate and analyze email addresses",
    "tags": [
      "email",
      "validate",
      "format",
      "osint"
    ],
    "difficulty": "beginner",
    "executionType": "client",
    "isFeatured": false,
    "inputs": [
      {
        "id": "email",
        "label": "Email Address",
        "type": "text",
        "placeholder": "user@example.com",
        "required": true
      }
    ]
  },
  {
    "id": "github-secret",
    "slug": "github-secret",
    "name": "GitHub Secret Pattern Checker",
    "category": "osint",
    "description": "Scan pasted text or uploaded files for likely secrets using local, redacted pattern matching with entropy checks and false-positive controls.",
    "shortDescription": "Detect secrets in code and files",
    "tags": [
      "github",
      "secret",
      "api-key",
      "token",
      "leak",
      "security"
    ],
    "difficulty": "intermediate",
    "executionType": "client",
    "isFeatured": false,
    "persistHistory": false,
    "inputs": [
      {
        "id": "input",
        "label": "Code / Text",
        "type": "textarea",
        "placeholder": "Paste code to scan for secrets..."
      },
      {
        "id": "files",
        "label": "Files",
        "type": "file",
        "helperText": "Optional. Scan one or more local files without uploading them.",
        "multiple": true
      },
      {
        "id": "allowlist",
        "label": "Allowlist Terms",
        "type": "textarea",
        "placeholder": "example-token\nfixture-secret",
        "helperText": "One term per line. Matching lines are skipped before reporting."
      },
      {
        "id": "ignoreComments",
        "label": "Ignore comment lines",
        "type": "checkbox",
        "defaultValue": true
      },
      {
        "id": "ignoreFixtures",
        "label": "Ignore test and fixture paths",
        "type": "checkbox",
        "defaultValue": true
      },
      {
        "id": "minEntropy",
        "label": "Minimum entropy",
        "type": "number",
        "defaultValue": 3.2,
        "helperText": "Raise this to reduce generic false positives."
      }
    ]
  },
  {
    "id": "cve-lookup",
    "slug": "cve-lookup",
    "name": "CVE & KEV Lookup",
    "category": "osint",
    "description": "Search the NVD CVE API and enrich matching vulnerabilities with CISA KEV status, FIRST EPSS exploitation probability, and OSV.dev affected open-source packages.",
    "shortDescription": "Search CVEs and known exploited status",
    "tags": [
      "cve",
      "nvd",
      "cisa",
      "kev",
      "vulnerability",
      "exploit"
    ],
    "difficulty": "intermediate",
    "executionType": "server",
    "isFeatured": true,
    "inputs": [
      {
        "id": "query",
        "label": "CVE ID or Keyword",
        "type": "text",
        "placeholder": "e.g., CVE-2021-44228 or Microsoft Exchange",
        "required": true
      },
      {
        "id": "severity",
        "label": "Severity Filter",
        "type": "select",
        "defaultValue": "",
        "options": [
          {
            "label": "Any severity",
            "value": ""
          },
          {
            "label": "Critical only",
            "value": "CRITICAL"
          },
          {
            "label": "High only",
            "value": "HIGH"
          },
          {
            "label": "Medium only",
            "value": "MEDIUM"
          },
          {
            "label": "Low only",
            "value": "LOW"
          }
        ]
      },
      {
        "id": "kevOnly",
        "label": "Known Exploited (CISA KEV) only",
        "type": "checkbox",
        "defaultValue": false
      },
      {
        "id": "ransomwareOnly",
        "label": "Known ransomware campaign use only",
        "type": "checkbox",
        "defaultValue": false
      },
      {
        "id": "resultsPerPage",
        "label": "Results Per Page",
        "type": "number",
        "defaultValue": 10,
        "helperText": "1-50 results per request"
      },
      {
        "id": "startIndex",
        "label": "Start Index",
        "type": "number",
        "defaultValue": 0,
        "helperText": "Use the Next Start Index item to load the next page"
      }
    ]
  },
  {
    "id": "xor-helper",
    "slug": "xor-helper",
    "name": "XOR Helper",
    "category": "ctf",
    "description": "XOR text or hex data with a key. Supports single-byte and multi-byte XOR operations common in CTF challenges.",
    "shortDescription": "XOR encode/decode data with a key",
    "tags": [
      "xor",
      "cipher",
      "ctf",
      "crypto",
      "key"
    ],
    "difficulty": "intermediate",
    "executionType": "client",
    "isFeatured": false,
    "inputs": [
      {
        "id": "input",
        "label": "Input",
        "type": "textarea",
        "placeholder": "Enter text or hex...",
        "required": true
      },
      {
        "id": "key",
        "label": "XOR Key",
        "type": "text",
        "placeholder": "Key (text or hex like 0x41)",
        "required": true
      },
      {
        "id": "inputFormat",
        "label": "Input Format",
        "type": "select",
        "defaultValue": "text",
        "options": [
          {
            "label": "Text",
            "value": "text"
          },
          {
            "label": "Hex",
            "value": "hex"
          }
        ]
      },
      {
        "id": "outputFormat",
        "label": "Output Format",
        "type": "select",
        "defaultValue": "text",
        "options": [
          {
            "label": "Text",
            "value": "text"
          },
          {
            "label": "Hex",
            "value": "hex"
          }
        ]
      }
    ]
  },
  {
    "id": "regex-tester",
    "slug": "regex-tester",
    "name": "Regex Tester",
    "category": "ctf",
    "description": "Test regular expressions against input text. View matches, groups, and match positions in real-time.",
    "shortDescription": "Test and debug regular expressions",
    "tags": [
      "regex",
      "regexp",
      "pattern",
      "test",
      "match"
    ],
    "difficulty": "intermediate",
    "executionType": "client",
    "isFeatured": false,
    "inputs": [
      {
        "id": "pattern",
        "label": "Regex Pattern",
        "type": "text",
        "placeholder": "\\b[A-Z]\\w+",
        "required": true
      },
      {
        "id": "flags",
        "label": "Flags",
        "type": "text",
        "placeholder": "gi",
        "defaultValue": "g"
      },
      {
        "id": "input",
        "label": "Test String",
        "type": "textarea",
        "placeholder": "Enter text to test against...",
        "required": true
      }
    ]
  }
] satisfies BaseToolMetadata[];

const browserProvider: ToolProvider = {
  id: 'browser',
  name: 'Browser Web APIs',
  kind: 'browser',
  optional: false,
};

const cyberkitProvider: ToolProvider = {
  id: 'cyberkit',
  name: 'CyberKit server route',
  kind: 'cyberkit',
  optional: false,
};

const providerOverrides: Partial<Record<string, ToolProvider[]>> = {
  'dns-lookup': [
    cyberkitProvider,
    { id: 'system-dns', name: 'Deployment DNS resolver with public-DNS fallback', kind: 'public-api', optional: false },
  ],
  'email-auth-audit': [
    cyberkitProvider,
    { id: 'system-dns', name: 'Deployment DNS resolver with public-DNS fallback', kind: 'public-api', optional: false },
  ],
  'fcrdns-check': [
    cyberkitProvider,
    { id: 'system-dns', name: 'Deployment DNS resolver with public-DNS fallback', kind: 'public-api', optional: false },
  ],
  'dns-over-https': [
    cyberkitProvider,
    { id: 'google-doh', name: 'Google Public DNS', kind: 'public-api', optional: false },
  ],
  'dns-propagation-check': [
    cyberkitProvider,
    { id: 'google-doh', name: 'Google Public DNS', kind: 'public-api', optional: false },
    { id: 'cloudflare-doh', name: 'Cloudflare DoH (1.1.1.1)', kind: 'public-api', optional: false },
    { id: 'quad9-doh', name: 'Quad9 DoH (9.9.9.9)', kind: 'public-api', optional: false },
  ],
  'whois-lookup': [
    cyberkitProvider,
    { id: 'iana-rdap', name: 'IANA RDAP bootstrap', kind: 'public-api', optional: false },
    { id: 'rdap-org', name: 'RDAP.org', kind: 'public-api', optional: false },
  ],
  'ip-lookup': [
    cyberkitProvider,
    { id: 'ipwhois', name: 'ipwho.is', kind: 'public-api', optional: false },
    { id: 'shodan-internetdb', name: 'Shodan InternetDB', kind: 'public-api', optional: false },
    { id: 'ripestat', name: 'RIPEstat BGP/RPKI', kind: 'public-api', optional: false },
    { id: 'abuseipdb', name: 'AbuseIPDB', kind: 'optional-api', optional: true },
    { id: 'shodan', name: 'Shodan', kind: 'optional-api', optional: true },
    { id: 'virustotal', name: 'VirusTotal', kind: 'optional-api', optional: true },
    { id: 'urlhaus', name: 'URLhaus', kind: 'optional-api', optional: true },
  ],
  'ip-reputation-check': [
    cyberkitProvider,
    { id: 'virustotal', name: 'VirusTotal', kind: 'optional-api', optional: true },
    { id: 'abuseipdb', name: 'AbuseIPDB', kind: 'optional-api', optional: true },
    { id: 'urlhaus', name: 'URLhaus', kind: 'optional-api', optional: true },
    { id: 'otx', name: 'AlienVault OTX', kind: 'optional-api', optional: true },
    { id: 'greynoise', name: 'GreyNoise Community', kind: 'optional-api', optional: true },
  ],
  'password-strength': [
    browserProvider,
    { id: 'hibp-pwned-passwords', name: 'Have I Been Pwned (optional k-anonymity)', kind: 'optional-api', optional: true },
  ],
  'pwned-password': [
    cyberkitProvider,
    { id: 'hibp-pwned-passwords', name: 'Have I Been Pwned Pwned Passwords', kind: 'public-api', optional: false },
  ],
  'ioc-extractor': [
    browserProvider,
    { id: 'virustotal', name: 'VirusTotal (opt-in)', kind: 'optional-api', optional: true },
    { id: 'abuseipdb', name: 'AbuseIPDB (opt-in)', kind: 'optional-api', optional: true },
    { id: 'urlhaus', name: 'URLhaus (opt-in)', kind: 'optional-api', optional: true },
    { id: 'otx', name: 'AlienVault OTX (opt-in)', kind: 'optional-api', optional: true },
    { id: 'greynoise', name: 'GreyNoise Community (opt-in)', kind: 'optional-api', optional: true },
  ],
  'cve-lookup': [
    cyberkitProvider,
    { id: 'nvd', name: 'NIST NVD', kind: 'public-api', optional: false },
    { id: 'cisa-kev', name: 'CISA KEV', kind: 'public-api', optional: false },
    { id: 'first-epss', name: 'FIRST EPSS', kind: 'public-api', optional: false },
    { id: 'osv-dev', name: 'OSV.dev', kind: 'public-api', optional: false },
  ],
};

const limitationOverrides: Partial<Record<string, string[]>> = {
  'hash-identifier': ['Results are format-based candidates, not proof of the originating algorithm.'],
  'ip-lookup': ['IP geolocation is approximate and must not be treated as a precise physical location. Shodan InternetDB reflects passive internet scan snapshots.'],
  'ip-reputation-check': ['Requires at least one configured reputation provider key on the server. Verdicts represent third-party signals, not proof.'],
  'email-auth-audit': ['DKIM verification checks common selectors only; custom selectors cannot be enumerated via DNS without a sample message header.'],
  'exif-viewer': ['The current parser reads a limited EXIF subset and does not cover all IPTC/XMP metadata.'],
  'pwned-password': ['Requires network access to the HIBP range service.'],
  'jwt-decoder': ['Signature verification supports HS256/384/512, RS256/384/512, PS256/384/512, and ES256/384/512 with a local secret, SPKI public key, or pasted JWKS. Decoding alone never proves authenticity.'],
  'github-secret': ['Pattern matching can still produce false positives and false negatives even with entropy, allowlists, and fixture/comment filters.'],
  'ioc-extractor': ['Provider enrichment is disabled by default and is not performed unless explicitly requested and configured.'],
};

function privacyLevelFor(tool: BaseToolMetadata): PrivacyLevel {
  if ([
    'password-generator',
    'password-strength',
    'jwt-decoder',
    'hmac-generator',
    'file-hash',
    'random-string',
    'github-secret',
    'exif-viewer',
    'file-signature',
    'string-extractor',
    'ioc-extractor',
  ].includes(tool.id)) {
    return 'sensitive-local';
  }
  if (tool.executionType === 'client') return 'local';
  if (providerOverrides[tool.id]?.some((provider) => provider.kind.endsWith('api'))) return 'external-provider';
  return 'server-proxied';
}

function coverageFor(toolId: string): ToolTestCoverage {
  if (toolId === 'pwned-password') {
    return { status: 'e2e', unit: true, route: true, fixtures: true, e2e: true };
  }
  if (['password-generator', 'password-strength', 'jwt-decoder', 'github-secret', 'ioc-extractor'].includes(toolId)) {
    return { status: 'integration', unit: true, route: false, fixtures: true, e2e: false };
  }
  if (
    [
      'http-header-checker',
      'ssl-checker',
      'cors-checker',
      'robots-txt-viewer',
      'security-txt-checker',
      'dns-lookup',
      'email-auth-audit',
      'dns-over-https',
      'dns-propagation-check',
      'fcrdns-check',
      'whois-lookup',
      'ip-lookup',
      'ip-reputation-check',
      'cve-lookup',
    ].includes(toolId)
  ) {
    return { status: 'integration', unit: true, route: true, fixtures: true, e2e: false };
  }
  return { status: 'unit', unit: true, route: false, fixtures: true, e2e: false };
}

export const allToolMetadata: ToolMetadata[] = rawToolMetadata.map((tool) => {
  const workspaceId = toolWorkspaceAssignments[tool.id as keyof typeof toolWorkspaceAssignments];
  const workspace = getWorkspaceForTool(tool.id);
  if (!workspaceId || !workspace) throw new Error(`Tool ${tool.id} is not assigned to a workspace.`);

  return {
    ...tool,
    workspaceId,
    capabilities: Array.from(new Set([workspaceId, tool.executionType, ...tool.tags])),
    maturity: workspace.maturity,
    privacyLevel: privacyLevelFor(tool),
    providers: providerOverrides[tool.id] ?? (tool.executionType === 'client' ? [browserProvider] : [cyberkitProvider]),
    expectedInputs: tool.inputs.map((input) => ({
      id: input.id,
      label: input.label,
      type: input.type,
      required: 'required' in input && input.required === true,
    })),
    limitations: limitationOverrides[tool.id] ?? [
      tool.executionType === 'client'
        ? 'Runs in the current browser and is limited by browser APIs and available memory.'
        : 'Availability and completeness depend on the target and upstream provider.',
    ],
    testCoverage: coverageFor(tool.id),
  };
});

export function getToolMetadataBySlug(slug: string): ToolMetadata | undefined {
  return allToolMetadata.find((tool) => tool.slug === slug);
}

export function getToolMetadataByCategory(category: string): ToolMetadata[] {
  return allToolMetadata.filter((tool) => tool.category === category);
}

export function getFeaturedToolMetadata(): ToolMetadata[] {
  return allToolMetadata.filter((tool) => tool.isFeatured);
}

export function searchToolMetadata(query: string): ToolMetadata[] {
  const q = query.toLowerCase().trim();
  if (!q) return allToolMetadata;
  return allToolMetadata.filter(
    (tool) =>
      tool.name.toLowerCase().includes(q) ||
      tool.shortDescription.toLowerCase().includes(q) ||
      tool.tags.some((tag) => tag.includes(q)) ||
      tool.category.includes(q)
  );
}
