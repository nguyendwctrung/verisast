"""Render runner events as compact notebook progress."""


class ColabProgress:
    def __init__(self, factory=None):
        if factory is None:
            from tqdm.auto import tqdm

            factory = tqdm
        self.factory = factory
        self.sources = None
        self.findings = None
        self.failed = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        for bar in (self.findings, self.sources):
            if bar is not None:
                bar.close()

    def __call__(self, event: dict) -> None:
        stage = event["stage"]
        status = event["status"]
        source = event["source_id"]
        completed, total = event["completed"], event["total"]
        if stage == "triage":
            if self.findings is None:
                description = f"{source} {event['variant']}-{event['repetition']}"
                self.findings = self.factory(total=total, desc=description,
                                             unit="finding", leave=False)
            self.findings.n = completed
            counts = {name: event[name] for name in ("uncertain", "errors", "retrieval_errors")
                      if name in event}
            self.findings.set_postfix(counts)
            if status != "running":
                self.findings.close()
                self.findings = None
            return
        if self.sources is None:
            self.sources = self.factory(total=total, desc="Sources", unit="source")
        self.sources.n = completed
        elapsed = event.get("duration_seconds")
        timing = f" | {elapsed:.1f}s" if isinstance(elapsed, (int, float)) else ""
        self.sources.set_postfix_str(f"{source} | {stage} | {status}{timing}")
        if stage == "source" and status in {"complete", "failed"}:
            self.failed += status == "failed"
            summary = [f"{completed}/{total} | {source} | {status} | failed={self.failed}"]
            for key in ("build_seconds", "scan_seconds", "covered_files", "required_files",
                        "findings", "contexts", "reason", "log"):
                if key in event:
                    summary.append(f"{key}={event[key]}")
            self.factory.write(" | ".join(summary))
