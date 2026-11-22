"""Count observed dispatches in a project and UTC time window, including retries."""
import argparse
from datetime import datetime
import json
import re


MARKER = "AUDIT_TRACK_DISPATCH_V1 "


def timestamp(value):
    instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if instant.utcoffset() is None:
        raise ValueError("TIMEZONE_REQUIRED")
    return round(instant.timestamp() * 1000)


def report(lines, project, start, end):
    if start >= end or project < 1:
        raise ValueError("INVALID_PROJECT_OR_WINDOW")
    plans = {track: set() for track in ("V2", "SCOPE")}
    entries = {track: set() for track in plans}
    attempts = dict.fromkeys(plans, 0)
    unattributed = dict.fromkeys(plans, 0)
    for line in lines:
        if MARKER not in line:
            continue
        row = json.loads(line.partition(MARKER)[2])
        if row["projectId"] != project or not start <= row["timeMs"] < end:
            continue
        track = row["track"]
        if track not in plans or type(row["planId"]) is not int or row["planId"] < 1:
            raise ValueError("INVALID_TRACK_EVENT")
        if not isinstance(row["entries"], list) or not all(re.fullmatch(r"[0-9a-f]{64}", key) for key in row["entries"]):
            raise ValueError("INVALID_TRACK_ENTRIES")
        attempts[track] += 1
        plans[track].add(row["planId"])
        entries[track].update(row["entries"])
        unattributed[track] += not row["entries"]
    counts = {}
    for track in plans:
        counts[track] = dict(attempts=attempts[track], attemptsWithoutEntry=unattributed[track])
        for name, groups in (("plans", plans), ("entries", entries)):
            denominator = sum(map(len, groups.values()))
            counts[track][name] = len(groups[track])
            counts[track][name + "Share"] = len(groups[track]) / denominator if denominator else None
    return dict(projectId=project, startMs=start, endExclusiveMs=end, tracks=counts,
                entryBasis={"V2": "frozen entry variants", "SCOPE": "ENTRYPOINT method keys"},
                denominator="sum of within-track distinct counts in supplied logs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=int, required=True)
    parser.add_argument("--start", required=True, type=timestamp)
    parser.add_argument("--end", required=True, type=timestamp)
    parser.add_argument("logs", nargs="+")
    args = parser.parse_args()

    def lines():
        for filename in args.logs:
            with open(filename, encoding="utf-8") as stream:
                yield from stream

    print(json.dumps(report(lines(), args.project, args.start, args.end), indent=2))
