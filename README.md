# ci-workflow-audit

Static audit of GitHub Actions workflow files for common supply-chain and secret-handling mistakes, for learning CI/CD security basics.

You give it a workflow YAML file. It reports findings as JSON: `pull_request_target` combined with contributor-code checkout, actions not pinned to a commit SHA, secrets echoed into logs, downloads piped straight to a shell, `permissions: write-all`, and a missing top-level permissions block.

## What it is

- An offline educational checker. It reads one file and prints findings with line numbers.
- A first-pass review aid before you trust a workflow with secrets.

## What it is NOT

- Not a full YAML parser. It is a line-based heuristic scan and can miss shapes it does not know or misread unusual formatting.
- Not a safety certification. A clean run does not make a workflow safe.
- It never runs the workflow or contacts GitHub.

## Usage

```
python ci_workflow_audit.py example.yml
```

`example.yml` is fictional and intentionally dangerous so you can see every finding type.

## Tests

```
python -m unittest -v
```

[VERIFY: run the tests yourself before citing the count in an interview.]

## Provenance

Initial code was AI-assisted. [TO FILL: Dahoba's own review notes.]
