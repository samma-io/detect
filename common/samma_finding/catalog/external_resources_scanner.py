"""Checks for external-resources-scanner. Findings are aggregated per origin
and per check; URLs in evidence and ``raw`` never carry a query string."""

PREFIX = "SAMMA-EXTRES-"

CHECKS = {
    "SAMMA-EXTRES-MIXED-ACTIVE": {
        "severity": "HIGH",
        "title": "Active content loaded over plain HTTP from an HTTPS page",
        "remediation": "Load scripts, stylesheets, fonts and frames over HTTPS only. Browsers "
                       "block most of them, which breaks the page, and any that load can be "
                       "rewritten by an attacker on the network.",
        "references": ["https://developer.mozilla.org/docs/Web/Security/Mixed_content"],
    },
    "SAMMA-EXTRES-MIXED-PASSIVE": {
        "severity": "MEDIUM",
        "title": "Images or media loaded over plain HTTP from an HTTPS page",
        "remediation": "Reference images, audio and video over HTTPS. A network attacker can "
                       "replace them, and the padlock is degraded in some browsers.",
        "references": ["https://developer.mozilla.org/docs/Web/Security/Mixed_content"],
    },
    "SAMMA-EXTRES-SRI-MISSING": {
        "severity": "MEDIUM",
        "title": "Third-party script or stylesheet without Subresource Integrity",
        "remediation": "Add an integrity attribute (and crossorigin) to script and link tags "
                       "that load code from another site, or host the file yourself. Without "
                       "it a compromised third party can run code on your pages.",
        "references": ["https://developer.mozilla.org/docs/Web/Security/Subresource_Integrity"],
    },
    "SAMMA-EXTRES-THIRD-PARTY-SCRIPT": {
        "severity": "INFO",
        "title": "Third-party script origin",
        "remediation": "No action is needed. Review that each third-party script origin is "
                       "still needed and trusted; it runs with the full rights of your page.",
        "references": [],
    },
    "SAMMA-EXTRES-THIRD-PARTY-IFRAME": {
        "severity": "LOW",
        "title": "Third-party frame embedded",
        "remediation": "Confirm the embedded site is trusted. Add a sandbox attribute and a "
                       "restrictive allow policy to frames that do not need more.",
        "references": ["https://developer.mozilla.org/docs/Web/HTML/Element/iframe#sandbox"],
    },
    "SAMMA-EXTRES-BLOCKLISTED": {
        "severity": "HIGH",
        "title": "Resource loaded from a blocklisted host",
        "remediation": "Remove the reference. The host is on a malware, phishing or "
                       "known-compromised-CDN list; treat the page as possibly tampered with "
                       "and find out how the reference got there.",
        "references": ["https://urlhaus.abuse.ch/"],
    },
    "SAMMA-EXTRES-INVENTORY": {
        "severity": "INFO",
        "title": "External resources inventory",
        "remediation": "No action is needed. This record lists the pages crawled and every "
                       "origin they load resources from.",
        "references": [],
    },
    "SAMMA-EXTRES-JS-VULN-CRITICAL": {
        "severity": "CRITICAL",
        "title": "JavaScript library with a known critical vulnerability",
        "remediation": "Update the library to a release that fixes the listed advisories, or "
                       "remove it. The version is read from the script's URL or content, so "
                       "confirm it on the page before acting. Libraries bundled into a larger "
                       "file are only found when their banner or hash is intact.",
        "references": ["https://github.com/RetireJS/retire.js"],
    },
    "SAMMA-EXTRES-JS-VULN-HIGH": {
        "severity": "HIGH",
        "title": "JavaScript library with a known high-severity vulnerability",
        "remediation": "Update the library to a release that fixes the listed advisories, or "
                       "remove it. The version is read from the script's URL or content, so "
                       "confirm it on the page before acting. Libraries bundled into a larger "
                       "file are only found when their banner or hash is intact.",
        "references": ["https://github.com/RetireJS/retire.js"],
    },
    "SAMMA-EXTRES-JS-VULN-MEDIUM": {
        "severity": "MEDIUM",
        "title": "JavaScript library with a known medium-severity vulnerability",
        "remediation": "Update the library to a release that fixes the listed advisories, or "
                       "remove it. The version is read from the script's URL or content, so "
                       "confirm it on the page before acting. Libraries bundled into a larger "
                       "file are only found when their banner or hash is intact.",
        "references": ["https://github.com/RetireJS/retire.js"],
    },
    "SAMMA-EXTRES-JS-VULN-LOW": {
        "severity": "LOW",
        "title": "JavaScript library with a known low-severity vulnerability",
        "remediation": "Update the library to a release that fixes the listed advisories, or "
                       "remove it. The version is read from the script's URL or content, so "
                       "confirm it on the page before acting. Libraries bundled into a larger "
                       "file are only found when their banner or hash is intact.",
        "references": ["https://github.com/RetireJS/retire.js"],
    },
}
