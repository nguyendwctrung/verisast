from unittest.mock import Mock

from colab_progress import ColabProgress


def test_progress_updates_bars_in_place_and_emits_source_summary():
    factory = Mock()
    with ColabProgress(factory) as report:
        common = {"source_id": "alpha/fixed", "total": 2}
        report({**common, "stage": "source", "status": "running", "completed": 0})
        report({**common, "stage": "database_create", "status": "running", "completed": 0})
        triage = {**common, "stage": "triage", "variant": "C", "repetition": 1}
        report({**triage, "status": "running", "completed": 0})
        report({**triage, "status": "running", "completed": 1, "uncertain": 1})
        report({**triage, "status": "complete", "completed": 2})
        report({**common, "stage": "source", "status": "complete", "completed": 1,
                "findings": 2, "contexts": 2})
    assert factory.call_count == 2
    messages = [call.args[0] for call in factory.write.call_args_list]
    assert len(messages) == 1
    assert "1/2" in messages[0] and "alpha/fixed" in messages[0]
