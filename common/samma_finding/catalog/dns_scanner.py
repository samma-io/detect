"""Checks for dns-scanner: one inventory record per target, one check for a
name that does not exist, and DNS hygiene checks (mail authentication, CAA,
DNSSEC, dangling CNAMEs)."""

PREFIX = "SAMMA-DNS-"

CHECKS = {
    "SAMMA-DNS-RECORDS": {
        "severity": "INFO",
        "title": "DNS records observed",
        "remediation": "No action is needed. This record keeps the DNS inventory so "
                       "changes and dangling records can be tracked.",
        "references": ["https://datatracker.ietf.org/doc/html/rfc1035"],
    },
    "SAMMA-DNS-NXDOMAIN": {
        "severity": "LOW",
        "title": "DNS name does not exist",
        "remediation": "Create the DNS record for the host or remove the Ingress or "
                       "scanner target that references it.",
        "references": ["https://datatracker.ietf.org/doc/html/rfc1035"],
    },
    "SAMMA-DNS-SPF-MISSING": {
        "severity": "MEDIUM",
        "title": "Mail-enabled domain has no SPF record",
        "remediation": "Publish a TXT record starting with v=spf1 that lists the hosts allowed to send mail for the domain and ends in -all (or ~all while rolling out).",
        "references": ["https://datatracker.ietf.org/doc/html/rfc7208"],
    },
    "SAMMA-DNS-SPF-PERMISSIVE": {
        "severity": "MEDIUM",
        "title": "SPF record allows any sender",
        "remediation": "Replace the +all or ?all ending of the SPF record with -all (or ~all while rolling out) so unlisted senders are not accepted.",
        "references": ["https://datatracker.ietf.org/doc/html/rfc7208"],
    },
    "SAMMA-DNS-SPF-TOO-MANY-LOOKUPS": {
        "severity": "LOW",
        "title": "SPF record exceeds the 10 DNS lookup limit",
        "remediation": "Flatten the SPF record: remove unused include, a, mx and redirect terms or replace them with ip4/ip6 ranges. Receivers return a permanent error above 10 lookups and may ignore the policy. The count covers the top-level record only, so the real total can be higher.",
        "references": ["https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.4"],
    },
    "SAMMA-DNS-DMARC-MISSING": {
        "severity": "MEDIUM",
        "title": "Mail-enabled domain has no DMARC record",
        "remediation": "Publish a TXT record at _dmarc.<domain> such as v=DMARC1; p=none; rua=mailto:<reports address>, then tighten the policy to quarantine and reject once reports are clean.",
        "references": ["https://datatracker.ietf.org/doc/html/rfc7489"],
    },
    "SAMMA-DNS-DMARC-POLICY-NONE": {
        "severity": "LOW",
        "title": "DMARC policy is p=none",
        "remediation": "p=none only monitors. After reviewing aggregate reports move the policy to p=quarantine and then p=reject.",
        "references": ["https://datatracker.ietf.org/doc/html/rfc7489"],
    },
    "SAMMA-DNS-DMARC-INVALID": {
        "severity": "LOW",
        "title": "DMARC record is invalid",
        "remediation": "Publish exactly one DMARC record at _dmarc.<domain> with a valid p= tag of none, quarantine or reject. Receivers ignore an invalid record.",
        "references": ["https://datatracker.ietf.org/doc/html/rfc7489"],
    },
    "SAMMA-DNS-DKIM-FOUND": {
        "severity": "INFO",
        "title": "DKIM selector found",
        "remediation": "No action is needed. This records which common DKIM selectors are published. Selectors that are not found are not reported: the scanner only probes a short fixed list.",
        "references": ["https://datatracker.ietf.org/doc/html/rfc6376"],
    },
    "SAMMA-DNS-DKIM-WEAK-KEY": {
        "severity": "MEDIUM",
        "title": "DKIM RSA key shorter than 1024 bits",
        "remediation": "Rotate the DKIM key to a 2048-bit RSA key (or Ed25519), publish it under a new selector and retire the old one.",
        "references": ["https://datatracker.ietf.org/doc/html/rfc6376", "https://datatracker.ietf.org/doc/html/rfc8301"],
    },
    "SAMMA-DNS-CAA-MISSING": {
        "severity": "LOW",
        "title": "No CAA record",
        "remediation": "Publish CAA records naming the certificate authorities allowed to issue certificates for the domain (an issue property with the CA domain).",
        "references": ["https://datatracker.ietf.org/doc/html/rfc8659"],
    },
    "SAMMA-DNS-CAA-PRESENT": {
        "severity": "INFO",
        "title": "CAA record present",
        "remediation": "No action is needed. This records which certificate authorities are allowed to issue for the domain.",
        "references": ["https://datatracker.ietf.org/doc/html/rfc8659"],
    },
    "SAMMA-DNS-DNSSEC-NOT-SIGNED": {
        "severity": "INFO",
        "title": "Domain is not DNSSEC signed",
        "remediation": "Consider enabling DNSSEC at the DNS host and publishing the DS record at the registrar. It is rated INFO because adoption is optional and not every registrar or DNS host supports it.",
        "references": ["https://datatracker.ietf.org/doc/html/rfc4033"],
    },
    "SAMMA-DNS-CNAME-DANGLING": {
        "severity": "HIGH",
        "title": "CNAME points to a name that does not exist (possible subdomain takeover)",
        "remediation": "Remove the CNAME or repoint it to a name that exists. A CNAME to a name nobody owns can let a third party claim the hostname.",
        "references": ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover"],
    },
    "SAMMA-DNS-CNAME-TAKEOVER-PRONE": {
        "severity": "HIGH",
        "title": "CNAME to a takeover-prone provider that no longer resolves (possible subdomain takeover)",
        "remediation": "Remove the CNAME, or recreate and claim the resource at the provider. Deleted resources on shared hosting platforms are a known subdomain takeover route.",
        "references": ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover"],
    },
    "SAMMA-DNS-CNAME-RECORD": {
        "severity": "INFO",
        "title": "CNAME record observed",
        "remediation": "No action is needed. This records a CNAME on the target or its www label that currently resolves.",
        "references": ["https://datatracker.ietf.org/doc/html/rfc1034"],
    },
}
