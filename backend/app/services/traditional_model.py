"""A deliberately naive 'perimeter trust' model: if you're on the corporate
network/VPN, you're trusted, full stop. Used only to produce the comparison
trace against the Zero Trust decision — never used for real enforcement."""


def evaluate_traditional(context: dict) -> dict:
    on_corporate_network = context.get("on_corporate_network", True)
    trace = []
    if context.get("credentials_compromised"):
        trace.append("Compromised account")
    else:
        trace.append("Valid login")

    if on_corporate_network:
        trace.append("Corporate network access -> ALLOWED (perimeter trust)")
        trace.append("OT network access -> ALLOWED (flat network)")
        if context.get("zone") == "OT":
            trace.append(f"{context.get('resource')} access -> ALLOWED (no segmentation)")
            trace.append("Lateral movement -> ALLOWED (no continuous verification)")
        decision = "ALLOW"
    else:
        trace.append("Not on corporate network -> BLOCK")
        decision = "BLOCK"

    return {"decision": decision, "trace": trace}
