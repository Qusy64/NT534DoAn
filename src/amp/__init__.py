"""AMP - Advanced Malware Protection gateway (NT534, Nhom 10).

Kien truc v2:
    mitmproxy -> archive triage (hoi mat khau neu can) -> threat intel
              -> [ML tinh]* -> CAPEv2 sandbox -> [ML dong]* -> verdict

(*) Cac tang danh dau sao chi hoat dong khi AMP_ML_ENABLED=1.
"""

__version__ = "2.0.0"
