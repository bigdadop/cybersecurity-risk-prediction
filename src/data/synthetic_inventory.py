"""Generate a SYNTHETIC asset inventory (demonstration data, clearly labelled as such).

No public dataset links real organisational assets to their vulnerabilities and to
incidents, so the asset level of this prototype runs on a simulated organisation.

  REAL       the CVEs, their publication dates, the products they affect (NVD CPE
             data) and every input the model uses to score a CVE
  SIMULATED  which assets exist, the software they run, which of a product's CVEs apply
             to the installed version, how fast each asset is patched, network exposure,
             open ports, business criticality and security controls (EDR, MFA)

The generator is seeded (config: synthetic_inventory.seed), so every run produces the
same inventory. Results computed on it demonstrate how the system works; they are not
evidence of real-world predictive performance.

Outputs in data/synthetic/:
  assets.csv                     one row per asset
  asset_software.csv             one row per (asset, product)
  asset_vulnerabilities.parquet  one row per (asset, CVE) that applies to the installed
                                 version, with its simulated patch delay

Run:  python -m src.data.synthetic_inventory
"""

import re

import numpy as np
import pandas as pd

from src.config import load_config, project_path
from src.data.feature_engineering import prepare_static_features
from src.data.ingest import load_interim_tables, load_manifest
from src.utils.logging_config import get_logger, setup_logging

log = get_logger(__name__)

# Product name -> (vendor regex, product regex) matched against NVD CPE names.
PRODUCT_CATALOGUE = {
    "Microsoft Windows 11": ("microsoft", r"windows_11(_\w+)?"),
    "Microsoft Windows 10": ("microsoft", r"windows_10(_\w+)?"),
    "Microsoft Windows Server 2019": ("microsoft", r"windows_server_2019"),
    "Microsoft Windows Server 2022": ("microsoft", r"windows_server_2022(_23h2)?"),
    "Linux kernel": ("linux", r"linux_kernel"),
    "Microsoft Exchange Server": ("microsoft", r"exchange_server"),
    "Microsoft SharePoint Server": ("microsoft", r"sharepoint_(server|enterprise_server)"),
    "Microsoft SQL Server": ("microsoft", r"sql_server"),
    "Microsoft 365 Apps / Office": ("microsoft", r"(365_apps|office)"),
    "Google Chrome": ("google", r"chrome"),
    "Mozilla Firefox": ("mozilla", r"firefox"),
    "Adobe Acrobat Reader": ("adobe", r"acrobat_reader(_dc)?"),
    "Apache HTTP Server": ("apache", r"http_server"),
    "nginx": ("(f5|nginx)", r"nginx"),
    "OpenSSL": ("openssl", r"openssl"),
    "OpenSSH": ("openbsd", r"openssh"),
    "PHP": ("php", r"php"),
    "Apache Tomcat": ("apache", r"tomcat"),
    "Oracle WebLogic Server": ("oracle", r"weblogic_server"),
    "Atlassian Confluence": ("atlassian", r"confluence(_server|_data_center)?"),
    "Jenkins": ("jenkins", r"jenkins"),
    "GitLab": ("gitlab", r"gitlab"),
    "PostgreSQL": ("postgresql", r"postgresql"),
    "MySQL": ("oracle", r"mysql(_server)?"),
    "VMware ESXi": ("vmware", r"esxi"),
    "VMware vCenter Server": ("vmware", r"vcenter_server"),
    "Fortinet FortiOS": ("fortinet", r"fortios"),
    "Palo Alto Networks PAN-OS": ("paloaltonetworks", r"pan-os"),
    "Ivanti Connect Secure": ("(ivanti|pulsesecure)", r"(connect_secure|pulse_connect_secure)"),
    "Citrix NetScaler ADC": ("citrix", r"(netscaler_application_delivery_controller|application_delivery_controller(_firmware)?)"),
    "Cisco IOS XE": ("cisco", r"ios_xe"),
    "Progress MOVEit Transfer": ("progress", r"moveit_transfer"),
}

WINDOWS_SERVER = ["Microsoft Windows Server 2019", "Microsoft Windows Server 2022"]

# Asset roles of the simulated organisation. 'share' = fraction of all assets.
ROLES = {
    "workstation": {"prefix": "WS", "share": 0.50, "segment": "user_lan", "internet_facing": False,
                    "criticality": [1, 2], "os": ["Microsoft Windows 11", "Microsoft Windows 10"],
                    "apps": ["Google Chrome", "Microsoft 365 Apps / Office", "Adobe Acrobat Reader", "Mozilla Firefox"],
                    "app_count": (2, 4), "ports": [135, 445], "edr": True, "remote_access": False},
    "web_server": {"prefix": "WEB", "share": 0.08, "segment": "dmz", "internet_facing": True, "criticality": [2, 3],
                   "os": ["Linux kernel"], "apps": ["Apache HTTP Server", "nginx", "OpenSSL", "OpenSSH", "PHP"],
                   "app_count": (3, 4), "ports": [22, 80, 443], "edr": True, "remote_access": False},
    "application_server": {"prefix": "APP", "share": 0.08, "segment": "server_lan", "internet_facing": False,
                           "criticality": [2, 3], "os": ["Linux kernel"] + WINDOWS_SERVER,
                           "apps": ["Apache Tomcat", "Oracle WebLogic Server", "Atlassian Confluence",
                                    "Microsoft SharePoint Server", "OpenSSL"],
                           "app_count": (1, 3), "ports": [22, 443, 8080, 8443], "edr": True, "remote_access": False},
    "database_server": {"prefix": "DB", "share": 0.06, "segment": "server_lan", "internet_facing": False,
                        "criticality": [4], "os": ["Linux kernel"] + WINDOWS_SERVER,
                        "apps": ["Microsoft SQL Server", "PostgreSQL", "MySQL"], "app_count": (1, 1),
                        "ports": [1433, 3306, 5432], "edr": True, "remote_access": False},
    "domain_controller": {"prefix": "DC", "share": 0.02, "segment": "server_lan", "internet_facing": False,
                          "criticality": [4], "os": WINDOWS_SERVER, "apps": [], "app_count": (0, 0),
                          "ports": [53, 88, 389, 445, 636], "edr": True, "remote_access": False},
    "file_server": {"prefix": "FS", "share": 0.03, "segment": "server_lan", "internet_facing": False,
                    "criticality": [3], "os": WINDOWS_SERVER, "apps": [], "app_count": (0, 0),
                    "ports": [139, 445], "edr": True, "remote_access": False},
    "mail_server": {"prefix": "MAIL", "share": 0.02, "segment": "dmz", "internet_facing": True, "criticality": [3],
                    "os": WINDOWS_SERVER, "apps": ["Microsoft Exchange Server"], "app_count": (1, 1),
                    "ports": [25, 443], "edr": True, "remote_access": True},
    "file_transfer_server": {"prefix": "MFT", "share": 0.01, "segment": "dmz", "internet_facing": True,
                             "criticality": [3], "os": WINDOWS_SERVER, "apps": ["Progress MOVEit Transfer"],
                             "app_count": (1, 1), "ports": [22, 443], "edr": True, "remote_access": True},
    "vpn_gateway": {"prefix": "VPN", "share": 0.03, "segment": "dmz", "internet_facing": True, "criticality": [4],
                    "os": ["Fortinet FortiOS", "Palo Alto Networks PAN-OS", "Ivanti Connect Secure", "Citrix NetScaler ADC"],
                    "apps": [], "app_count": (0, 0), "ports": [443, 500, 4500], "edr": False, "remote_access": True},
    "network_device": {"prefix": "NET", "share": 0.06, "segment": "management", "internet_facing": False,
                       "criticality": [3], "os": ["Cisco IOS XE"], "apps": [], "app_count": (0, 0),
                       "ports": [22, 161, 443], "edr": False, "remote_access": False},
    "hypervisor": {"prefix": "HV", "share": 0.05, "segment": "management", "internet_facing": False,
                   "criticality": [4], "os": ["VMware ESXi"], "apps": [], "app_count": (0, 0),
                   "ports": [443, 902], "edr": False, "remote_access": False},
    "virtualisation_manager": {"prefix": "VC", "share": 0.02, "segment": "management", "internet_facing": False,
                               "criticality": [4], "os": ["VMware vCenter Server"], "apps": [], "app_count": (0, 0),
                               "ports": [443], "edr": False, "remote_access": False},
    "devops_server": {"prefix": "DEV", "share": 0.04, "segment": "server_lan", "internet_facing": False,
                      "criticality": [2], "os": ["Linux kernel"], "apps": ["Jenkins", "GitLab", "OpenSSH"],
                      "app_count": (2, 3), "ports": [22, 443, 8080], "edr": True, "remote_access": False},
}
APPLIANCE_ROLES = {"vpn_gateway", "network_device", "hypervisor", "virtualisation_manager"}
BUSINESS_UNITS = ["Finance", "Human Resources", "Engineering", "Sales", "Operations", "Customer Support"]


def role_counts(n_assets):
    """Number of assets per role (workstations absorb rounding differences)."""
    counts = {role: max(1, round(spec["share"] * n_assets)) for role, spec in ROLES.items()}
    counts["workstation"] += n_assets - sum(counts.values())
    return counts


def match_product_cves(products, catalogue=PRODUCT_CATALOGUE):
    """{product name: set of CVE IDs whose NVD CPE vendor/product matches the catalogue}."""
    matched = {}
    for name, (vendor_pattern, product_pattern) in catalogue.items():
        vendor_ok = products["vendor"].str.fullmatch(vendor_pattern, flags=re.IGNORECASE)
        product_ok = products["product"].str.fullmatch(product_pattern, flags=re.IGNORECASE)
        matched[name] = set(products.loc[vendor_ok & product_ok, "cve_id"])
    return matched


def simulate_assets(config, rng, latest_date):
    settings = config["synthetic_inventory"]
    maturity_levels = list(settings["patch_delay_mean_days"])
    assets, software = [], []
    for role, count in role_counts(settings["n_assets"]).items():
        spec = ROLES[role]
        for number in range(1, count + 1):
            asset_id = f"{spec['prefix']}-{number:03d}"
            maturity_probs = [0.15, 0.45, 0.40] if role in APPLIANCE_ROLES else [0.30, 0.50, 0.20]
            maturity = rng.choice(maturity_levels, p=maturity_probs)
            deployed = latest_date - pd.Timedelta(days=int(rng.integers(180, 5 * 365)))
            edr = "n/a" if not spec["edr"] else ("yes" if rng.random() < {"fast": 0.95, "standard": 0.85, "slow": 0.6}[maturity] else "no")
            mfa = "n/a" if not spec["remote_access"] else ("yes" if rng.random() < 0.75 else "no")
            admin_exposed = "yes" if role in APPLIANCE_ROLES and spec["internet_facing"] and rng.random() < 0.2 else "no"
            assets.append({
                "asset_id": asset_id, "role": role, "segment": spec["segment"],
                "internet_facing": spec["internet_facing"],
                "criticality": int(rng.choice(spec["criticality"])),
                "business_unit": rng.choice(BUSINESS_UNITS) if role == "workstation" else "IT Infrastructure",
                "patch_maturity": maturity, "deployed_date": deployed.normalize(),
                "open_ports": " ".join(str(p) for p in spec["ports"]),
                "edr_installed": edr, "mfa_enforced": mfa, "remote_access": spec["remote_access"],
                "admin_interface_exposed": admin_exposed, "data_origin": "synthetic",
            })
            chosen = [rng.choice(spec["os"])]
            low, high = spec["app_count"]
            if high > 0:
                n_apps = int(rng.integers(low, high + 1))
                chosen += list(rng.choice(spec["apps"], size=min(n_apps, len(spec["apps"])), replace=False))
            software.extend({"asset_id": asset_id, "product": str(p)} for p in chosen)
    return pd.DataFrame(assets), pd.DataFrame(software)


def simulate_vulnerabilities(assets, software, product_cves, published, config, rng):
    """For each (asset, product): the product's CVEs published after the asset was
    deployed, each applying to the installed version with probability q, and each
    getting a random patch delay (exponential, mean by patch maturity)."""
    settings = config["synthetic_inventory"]
    q = settings["version_applicability"]
    asset_info = assets.set_index("asset_id")
    rows = []
    for item in software.itertuples(index=False):
        asset = asset_info.loc[item.asset_id]
        cves = [c for c in product_cves.get(item.product, ()) if published.get(c, pd.NaT) >= asset["deployed_date"]]
        cves.sort()
        if not cves:
            continue
        applies = rng.random(len(cves)) < q
        mean_delay = settings["patch_delay_mean_days"][asset["patch_maturity"]]
        never = rng.random(len(cves)) < settings["never_patched_probability"][asset["patch_maturity"]]
        delays = np.where(never, np.inf, rng.exponential(mean_delay, len(cves)).round(1))
        for cve_id, apply, delay in zip(cves, applies, delays):
            if apply:
                rows.append({"asset_id": item.asset_id, "cve_id": cve_id, "product": item.product,
                             "published": published[cve_id], "patch_delay_days": float(delay)})
    return pd.DataFrame(rows)


def open_vulnerabilities_on(date, assets, asset_vulns, static):
    """(asset, CVE) pairs open on `date`: the asset exists, the CVE is published and
    NVD's product data linking it to the product was available before `date`, and the
    simulated patch has not been applied yet."""
    date = pd.Timestamp(date)
    vulns = asset_vulns.merge(assets[["asset_id", "deployed_date"]], on="asset_id")
    known_product = vulns["cve_id"].map(static["nvd_cpe_from"]) < date
    never_patched = np.isinf(vulns["patch_delay_days"])
    delay = pd.to_timedelta(vulns["patch_delay_days"].where(~never_patched, 0), unit="D")
    not_yet_patched = never_patched | (vulns["published"] + delay >= date)
    is_open = (vulns["deployed_date"] < date) & (vulns["published"] < date) & known_product & not_yet_patched
    return vulns[is_open].drop(columns=["deployed_date"]).reset_index(drop=True)


def run_synthetic_inventory(config):
    settings = config["synthetic_inventory"]
    rng = np.random.default_rng(settings["seed"])
    tables = load_interim_tables(config)
    manifest = load_manifest(config)
    latest = pd.Timestamp(manifest["snapshot_date"])

    product_cves = match_product_cves(tables["cve_products"])
    for name, cves in product_cves.items():
        if not cves:
            log.warning("Catalogue product '%s' matched no CVEs in NVD's CPE data", name)
    published = tables["cves"].set_index("cve_id")["published"]

    assets, software = simulate_assets(config, rng, latest)
    asset_vulns = simulate_vulnerabilities(assets, software, product_cves, published, config, rng)

    folder = project_path(config, "synthetic")
    folder.mkdir(parents=True, exist_ok=True)
    assets.to_csv(folder / "assets.csv", index=False)
    software.to_csv(folder / "asset_software.csv", index=False)
    asset_vulns.to_parquet(folder / "asset_vulnerabilities.parquet", index=False)
    static = prepare_static_features(tables, config)
    open_now = open_vulnerabilities_on(latest, assets, asset_vulns, static)
    log.info("Synthetic inventory: %d assets, %d installed products, %d applicable (asset, CVE) pairs, "
             "%d open on %s", len(assets), len(software), len(asset_vulns), len(open_now), f"{latest:%Y-%m-%d}")
    return assets, software, asset_vulns


def load_inventory(config):
    folder = project_path(config, "synthetic")
    if not (folder / "assets.csv").exists():
        raise FileNotFoundError("Synthetic inventory not found. Run: python -m src.data.synthetic_inventory")
    # keep_default_na=False keeps the text "n/a" (not applicable) instead of turning it into a missing value.
    assets = pd.read_csv(folder / "assets.csv", parse_dates=["deployed_date"], keep_default_na=False)
    software = pd.read_csv(folder / "asset_software.csv")
    asset_vulns = pd.read_parquet(folder / "asset_vulnerabilities.parquet")
    return assets, software, asset_vulns


def main():
    setup_logging()
    run_synthetic_inventory(load_config())


if __name__ == "__main__":
    main()
