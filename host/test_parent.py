"""The host forwards exactly what the enclave's supervisor names — no more hosts, no other ports."""
import os, re, unittest

HERE = os.path.dirname(os.path.abspath(__file__))


class EgressTable(unittest.TestCase):
    def test_parent_matches_the_supervisor(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("parent", os.path.join(HERE, "parent.py"))
        parent = importlib.util.module_from_spec(spec); spec.loader.exec_module(parent)
        go = open(os.path.join(HERE, "..", "enclave", "supervisor", "main.go")).read()
        table = {int(p): h for p, h in re.findall(r'\{"127\.0\.0\.\d+:443", (\d+), "([a-z0-9.-]+)"\}', go)}
        self.assertEqual(parent.EGRESS, table)
        self.assertEqual(set(table.values()), {"inference.tinfoil.sh", "atc.tinfoil.sh"})


if __name__ == "__main__":
    unittest.main()
