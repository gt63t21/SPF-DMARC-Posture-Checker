"""Maps SPF include targets to the company behind them.

Matching is by domain suffix, so "sendgrid.net" also covers "u123.wl.sendgrid.net".
"""

VENDORS = {
    "_spf.google.com": "Google Workspace",
    "spf.protection.outlook.com": "Microsoft 365",
    "amazonses.com": "Amazon SES",
    "sendgrid.net": "Twilio SendGrid",
    "mailgun.org": "Mailgun",
    "servers.mcsv.net": "Mailchimp",
    "mandrillapp.com": "Mailchimp Transactional (Mandrill)",
    "spf.mtasv.net": "Postmark",
    "sparkpostmail.com": "SparkPost",
    "_spf.salesforce.com": "Salesforce",
    "exacttarget.com": "Salesforce Marketing Cloud",
    "hubspotemail.net": "HubSpot",
    "mktomail.com": "Adobe Marketo",
    "zendesk.com": "Zendesk",
    "freshdesk.com": "Freshdesk",
    "pphosted.com": "Proofpoint",
    "mimecast.com": "Mimecast",
    "zoho.com": "Zoho",
    "messagingengine.com": "Fastmail",
    "protonmail.ch": "Proton Mail",
    "icloud.com": "Apple iCloud Mail",
}


def is_under(name: str, parent: str) -> bool:
    return name == parent or name.endswith("." + parent)


def vendor_for(name: str) -> str | None:
    return next((vendor for suffix, vendor in VENDORS.items() if is_under(name, suffix)), None)
