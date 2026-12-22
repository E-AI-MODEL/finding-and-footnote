# Security

Report suspected vulnerabilities privately through the repository owner's security contact or GitHub private vulnerability reporting if enabled. Do not include credentials, private records, exploit bodies or personal information in public issues.

The app issues only reviewed, bounded HTTPS GET requests. The GitHub connection is restricted to public repository data; the reviewed publisher proxy accepts only fixed host/path/parameter combinations. Redirects are rejected. The metadata indexes are used only for record counts and dates, not exploit code.

Source and report contents are untrusted data. A SHA-256 digest describes captured bytes or an internal audit serialization; it is not a signature, source authentication or proof of a security outcome. Imported reports are not rechecked against publishers. Browser data is local to the visitor.
