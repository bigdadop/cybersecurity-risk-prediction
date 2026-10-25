"""Eligibility and label rules for the CVE-level prediction task.

For a cutoff date T and a horizon H (90 days by default):

  * A CVE is ELIGIBLE at T if it was published before T, is not rejected, and was
    not already in the CISA KEV catalogue before T. (CVEs already in KEV are known
    to be exploited, so there is nothing left to predict for them.)
  * Its LABEL is 1 if CISA added it to KEV on a day d with  T <= d < T + H,
    and 0 otherwise.

What the label means: "public evidence of exploitation in the wild appeared within
the next H days". It does NOT mean that any particular organisation or asset was
attacked, and a 0 does not prove the CVE was never exploited (KEV is incomplete).
"""

import pandas as pd


def label_window_end(cutoff, horizon_days):
    """First day AFTER the label window [cutoff, cutoff + horizon)."""
    return pd.Timestamp(cutoff) + pd.Timedelta(days=horizon_days)


def kev_ids_before(kev, cutoff):
    """CVE IDs that were already in KEV before the cutoff day."""
    return set(kev.loc[kev["date_added"] < pd.Timestamp(cutoff), "cve_id"])


def eligible_cves(cves, kev, cutoff):
    """Rows of `cves` that are eligible for prediction at the cutoff."""
    cutoff = pd.Timestamp(cutoff)
    published_before = cves["published"] < cutoff
    already_known = cves["cve_id"].isin(kev_ids_before(kev, cutoff))
    return cves[published_before & ~already_known]


def make_labels(cve_ids, kev, cutoff, horizon_days):
    """Return a 0/1 Series (aligned with cve_ids) using the KEV label rule."""
    cutoff = pd.Timestamp(cutoff)
    end = label_window_end(cutoff, horizon_days)
    in_window = kev[(kev["date_added"] >= cutoff) & (kev["date_added"] < end)]
    labels = pd.Series(cve_ids).isin(set(in_window["cve_id"])).astype(int)
    labels.index = getattr(cve_ids, "index", labels.index)
    return labels


def check_label_windows_complete(cutoffs, horizon_days, kev_snapshot_date):
    """Stop if a label window ends after the KEV snapshot: those labels would still be
    unknown, and treating them as 0 would create false negatives."""
    snapshot = pd.Timestamp(kev_snapshot_date)
    incomplete = [c for c in cutoffs if label_window_end(c, horizon_days) > snapshot]
    if incomplete:
        dates = ", ".join(f"{c:%Y-%m-%d}" for c in incomplete)
        raise ValueError(f"Label windows for cutoffs {dates} end after the KEV snapshot ({snapshot:%Y-%m-%d}). "
                         "Move the test period earlier or download newer data.")


def check_split_order(splits, horizon_days):
    """Splits must follow each other in time, and each split's last label window must
    end before the next split's first cutoff (so no label is known 'too early')."""
    names = list(splits)
    for earlier, later in zip(names, names[1:]):
        last_window_end = label_window_end(max(splits[earlier]), horizon_days)
        first_later = min(splits[later])
        if last_window_end > first_later:
            raise ValueError(f"The '{earlier}' labels (window ending {last_window_end:%Y-%m-%d}) overlap the "
                             f"'{later}' split, which starts {first_later:%Y-%m-%d}.")
