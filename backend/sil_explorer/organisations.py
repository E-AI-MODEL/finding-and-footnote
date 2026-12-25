"""What kind of organisation it is and how large, for those that stand in the news most. Written by hand, each line with its year and source.

The CVE Program's list says neither. Numbers are rounded. An organisation without a source here gets no size: `who.kind` then reads only
its legal form from the official name.
"""
_PEERS = ("Trading Economics", "https://tradingeconomics.com/ftnt:us:employees")      # headcounts of listed companies; read, like every source here, on 25 December 2026
_LARGEST = ("Stock Analysis", "https://stockanalysis.com/list/most-employees/")
_LISTED = "a commercial company, listed on the stock exchange"

# plain name, as `who._plain` makes it: (kind, size in words, (publisher, address) of the source)
FACTS = {
    "mitre": ("a not-for-profit company that works mostly for the US government", "about 10,000 employees", ("MITRE", "https://mitre.github.io/secure-coding-case-studies/about")),
    "apache": ("a non-profit foundation, run almost entirely by volunteers", "about 10,000 people who may change its code (2026)", ("Apache annual report", "https://apache.org/foundation/docs/FY2026AnnualReport.pdf")),
    "python": ("a non-profit foundation", "about 13 staff (2025)", ("Python discussion forum", "https://discuss.python.org/t/connecting-the-dots-a-new-blog-post-from-the-psf/104717")),
    "openjs": ("a non-profit organisation", "", ("Node.js", "https://nodejs.org/en/foundation/case-studies/")),
    "github": ("a commercial company, owned by Microsoft", "about 3,000 employees (2026, an estimate)", ("Revelio Labs", "https://www.reveliolabs.com/companies/github/employees/")),
    "redhat": ("a commercial company, owned by IBM", "about 19,000 employees (2026)", ("Wikipedia", "https://en.wikipedia.org/wiki/Red_Hat")),
    "vulncheck": ("a commercial company", "about 50 employees (an estimate)", ("Built In", "https://builtin.com/company/vulncheck")),
    "patchstack": ("a commercial company", "about 50 employees (2026, an estimate)", ("Tracxn", "https://tracxn.com/d/companies/patchstack/__YaYvghGchycCJ6ZqoOQXLQ4bmMrsw50rjy26Xk8xE_o")),
    "wordfence": ("a commercial company", "between 11 and 50 employees (an estimate)", ("ZoomInfo", "https://www.zoominfo.com/c/defiant/398003564")),
    "google": ("a commercial company, part of the listed company Alphabet", "about 190,000 employees in all of Alphabet (2025)", ("Stock Analysis", "https://stockanalysis.com/stocks/goog/employees/")),
    "sap": (_LISTED, "about 111,000 employees (2025)", ("SAP annual report", "https://www.sap.com/integrated-reports/2025/en/csrd/social-performance.html")),
    "fortinet": (_LISTED, "about 15,000 employees (2025)", ("Bullfincher", "https://bullfincher.io/companies/fortinet/number-of-employees")),
    "ibm": (_LISTED, "about 264,000 employees (2026)", _LARGEST),
    "siemens": (_LISTED, "about 319,000 employees (2026)", _LARGEST),
    "amazon": (_LISTED, "about 1.6 million employees (2026)", _LARGEST),
    "hitachi": (_LISTED, "about 288,000 employees (2026)", _LARGEST),
    "adobe": (_LISTED, "about 31,000 employees (2024)", _PEERS),
    "akamai": (_LISTED, "about 11,000 employees (2024)", _PEERS),
    "apple": (_LISTED, "about 166,000 employees (2025)", _PEERS),
    "aristanetworks": (_LISTED, "about 4,400 employees (2024)", _PEERS),
    "autodesk": (_LISTED, "about 14,000 employees (2024)", _PEERS),
    "checkpoint": (_LISTED, "about 6,500 employees (2023)", _PEERS),
    "cisco": (_LISTED, "about 90,000 employees (2024)", _PEERS),
    "f5": (_LISTED, "about 6,600 employees (2024)", _PEERS),
    "hp": (_LISTED, "about 58,000 employees (2024)", _PEERS),
    "intel": (_LISTED, "about 109,000 employees (2024)", _PEERS),
    "microsoft": (_LISTED, "about 228,000 employees (2025)", _PEERS),
    "netgear": (_LISTED, "about 640 employees (2023)", _PEERS),
    "oracle": (_LISTED, "about 159,000 employees (2024)", _PEERS),
    "paloaltonetworks": (_LISTED, "about 15,000 employees (2024)", _PEERS),
    "qualys": (_LISTED, "about 2,400 employees (2024)", _PEERS),
    "salesforce": (_LISTED, "about 73,000 employees (2024)", _PEERS),
    "servicenow": (_LISTED, "about 23,000 employees (2023)", _PEERS),
    "trendmicro": (_LISTED, "about 7,400 employees (2023)", _PEERS),
    "zoom": (_LISTED, "about 7,400 employees (2025)", _PEERS),
}
# Other names under which the CVE Program or a record knows the same organisation.
ALSO = {"psf": "python", "openjsf": "openjs", "apachesoftware": "apache", "amzn": "amazon", "aws": "amazon", "amazoncom": "amazon", "amazonwebservices": "amazon", "chrome": "google", "googlechrome": "google", "googleandroid": "google", "android": "google", "talos": "cisco", "ciscosystems": "cisco",
        "paloalto": "paloaltonetworks", "arista": "aristanetworks", "f5networks": "f5", "trend": "trendmicro", "defiant": "wordfence", "checkpointtechnologies": "checkpoint", "hpinc": "hp", "zoomcommunications": "zoom", "zoomvideocommunications": "zoom", "siemensag": "siemens", "sapse": "sap", "githubm": "github", "themitre": "mitre"}
