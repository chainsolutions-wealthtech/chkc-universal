# Public distribution — initial candidate

Derived from the restored CHKC/SCCI engine and the generic machine-readable contracts of the 0.1.15 private plugin. This is a public-source candidate, not an exact reproduction of the deployed private plugin. No private plugin manifest, connector app binding, conversation export, private archive, live inventory or operational proof is included.

The three adapted engine files replace five installation-specific document/project/root identifiers and a quota-scope string with synthetic test fixtures. No live authority is provided by this distribution. Existing live adapters are reference implementations; use only with independently authorized, explicitly configured deployments after review. The synthetic fixture namespace must never be treated as a native project binding.

Run the offline suite with Python and the validation dependency: `python -m pip install -r requirements-validation.txt`, then from `engine/` run `python -W error::ResourceWarning -m unittest -q`.

The seven generic JSON contracts are not live inventories or project records. No license has yet been selected. No automatic chat collection, production service or native MCP execution is certified by this repository.
