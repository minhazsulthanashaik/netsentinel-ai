# Privacy, Security & Responsible Use (Phase 0)

## 1. Defensive Decision-Support Only
NetSentinel AI is a defensive monitoring and analyst decision-support tool. It **does not** automatically block traffic, drop packets, or modify firewall rules, and it does not replace a full enterprise IDS/SIEM. All alerts require human validation.

## 2. Authorized & Isolated Use
- Develop and test locally first using public benchmark datasets or controlled lab traffic.
- Only capture or inspect live network traffic on networks you own or have explicit written/authorized permission to monitor.
- Never commit `.env` files, credentials, API keys, tokens, raw PCAP/PCAPNG files, or sensitive logs to version control.

## 3. Data Minimization & Sensitive Metadata
- Prefer flow-level summary features and source record references over storing full raw packet payloads unless explicitly authorized and justified.
- Treat IP addresses, host identifiers, and network metadata as potentially sensitive. Apply access controls, retention limits, and redaction/anonymization when capturing screenshots, logs, or demo artifacts.

## 4. Model & Benchmark Limitations
- Model explanations (such as SHAP feature attributions) describe **model behavior**, not causal proof of an attack.
- Benchmark dataset metrics reflect specific capture conditions, label quality, and class distributions; they may not transfer directly to production networks, encrypted traffic, or unseen attack techniques. Always report class-wise metrics, false-positive behavior, and limitations transparently.