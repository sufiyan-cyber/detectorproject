#!/usr/bin/env python3
import sys, csv, json, re, ast
from typing import Any, Dict, Tuple

RE_PHONE   = re.compile(r'(?<!\d)(\d{10})(?!\d)')
RE_AADHAAR = re.compile(r'(?<!\d)(\d{4}\s?\d{4}\s?\d{4})(?!\d)')
RE_PASSPORT= re.compile(r'\b([A-PR-WY][0-9]{7})\b', re.I)
RE_EMAIL   = re.compile(r'\b[a-zA-Z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')
RE_UPI     = re.compile(r'\b[a-zA-Z0-9._-]{2,}@[A-Za-z]{2,12}\b')
RE_IPV4    = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b')

UPI_HANDLES_HINT = {"upi","ybl","axl","paytm","okaxis","okhdfcbank","okicici","oksbi","ibl","apl","fst"}

def mask_phone(s: str) -> str:
    d = re.sub(r'\D', '', s)
    return f"{d[:2]}XXXXXX{d[-2:]}" if len(d) == 10 else "[REDACTED_PII]"

def mask_aadhaar(s: str) -> str:
    d = re.sub(r'\D', '', s)
    return f"XXXX XXXX {d[-4:]}" if len(d) == 12 else "[REDACTED_PII]"

def mask_passport(s: str) -> str:
    return s[:1].upper() + "XXXXXXX"

def mask_upi(s: str) -> str:
    if "@" not in s: return "[REDACTED_PII]"
    local, handle = s.split("@", 1)
    keep = local[:2]
    return f"{keep}{'X'*max(3, len(local)-2)}@{handle}"

def mask_email(s: str) -> str:
    try:
        local, domain = s.split("@", 1)
        return (local[:2] + "XXX") + "@" + domain
    except:
        return "[REDACTED_PII]"

def mask_name(full: str) -> str:
    parts = [p for p in re.split(r'\s+', full.strip()) if p]
    if len(parts) < 2:
        return full[:1] + "XXX" if full else full
    return " ".join((p[:1] + "XXX") for p in parts)

def mask_ip(_: str) -> str:
    return "X.X.X.X"

def mask_generic(_: str) -> str:
    return "[REDACTED_PII]"

class PIIProcessor:
    def __init__(self):
        self.has_name = False
        self.has_email = False
        self.has_address = False
        self.has_ip_or_device = False
        self.found_standalone = False
        self.seen_city = False
        self.seen_pin = False

    def process(self, obj: Any) -> Tuple[Any, bool]:
        red = self._walk(None, obj)
        if self.seen_city and self.seen_pin:
            self.has_address = True
        is_pii = self.found_standalone or (sum([self.has_name, self.has_email, self.has_address, self.has_ip_or_device]) >= 2)
        return red, is_pii

    def _walk(self, k: str, v: Any) -> Any:
        if isinstance(v, dict):
            return {kk: self._walk(kk, vv) for kk, vv in v.items()}
        if isinstance(v, list):
            return [self._walk(k, x) for x in v]
        if isinstance(v, str):
            return self._redact_field(k or "", v)
        return v

    def _redact_field(self, k: str, v: str) -> str:
        out = v

        if RE_AADHAAR.search(out):
            self.found_standalone = True
            out = RE_AADHAAR.sub(lambda m: mask_aadhaar(m.group(0)), out)

        if RE_PHONE.search(out):
            out = RE_PHONE.sub(lambda m: mask_phone(m.group(0)), out)
            self.found_standalone = True

        if RE_PASSPORT.search(out):
            out = RE_PASSPORT.sub(lambda m: mask_passport(m.group(0)), out)
            self.found_standalone = True

        for m in RE_UPI.findall(v):
            handle = m.split("@",1)[1].lower()
            if "." not in handle or handle in UPI_HANDLES_HINT:
                out = out.replace(m, mask_upi(m))
                self.found_standalone = True

        if k.lower() in {"name"} and len(v.strip().split()) >= 2:
            self.has_name = True
            out = mask_name(v)

        if k.lower() in {"first_name","last_name"}:
            pass
        if k.lower() == "first_name" and v.strip():
            if v and v.strip() and isinstance(v, str):
                if v and v.strip() and isinstance(v, str):
                    if v.strip() and isinstance(v, str):
                        pass
        if k.lower() == "last_name" and v.strip():
            pass

        if RE_EMAIL.search(v) and k.lower() in {"email","username"}:
            self.has_email = True
            out = RE_EMAIL.sub(lambda m: mask_email(m.group(0)), out)

        if k.lower() in {"address","address_proof"} and v.strip():
            self.has_address = True
            out = mask_generic(v)

        if k.lower() == "city" and v.strip():
            self.seen_city = True
        if k.lower() == "pin_code" and re.fullmatch(r'\d{6}', v.strip() or ""):
            self.seen_pin = True

        if k.lower() in {"ip_address","device_id"}:
            self.has_ip_or_device = True
            out = mask_ip(v) if k.lower() == "ip_address" else (v[:3] + "***")

        if RE_IPV4.search(v):
            self.has_ip_or_device = True
            out = RE_IPV4.sub(mask_ip, out)

        return out

def parse_json_cell(s: str) -> Dict[str, Any]:
    if not s: return {}
    try:
        return json.loads(s)
    except:
        try:
            return json.loads(s.replace("'", '"'))
        except:
            try:
                val = ast.literal_eval(s)
                if isinstance(val, dict): return val
            except:
                return {}
    return {}

def main():
    if len(sys.argv) != 2:
        print("Usage: python3 detector_full_candidate_name.py iscp_pii_dataset.csv")
        sys.exit(1)
    inp = sys.argv[1]
    outp = "redacted_output_candidate_full_name.csv"
    with open(inp, newline='', encoding="utf-8") as f_in, open(outp, "w", newline='', encoding="utf-8") as f_out:
        r = csv.DictReader(f_in)
        w = csv.DictWriter(f_out, fieldnames=["record_id","redacted_data_json","is_pii"])
        w.writeheader()
        for row in r:
            rid = row.get("record_id")
            data = parse_json_cell(row.get("Data_json") or "{}")
            p = PIIProcessor()
            red, flag = p.process(data)
            w.writerow({"record_id": rid, "redacted_data_json": json.dumps(red, ensure_ascii=False), "is_pii": str(bool(flag))})

if __name__ == "__main__":
    main()
