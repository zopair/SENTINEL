# Local test run on `a9febec`

Recorded on commit `a9febece5402842d68a6468a432b7c8b3082f950`, in a working tree of that commit.

The suite was run in five groups because a single run of the whole suite exceeds this environment's
120 second command limit. `addopts=""` is needed because the project sets `addopts=-q` in
`pyproject.toml`, and a second `-q` suppresses the summary line that carries the count.

## Collection

```
$ python3 -m pytest --collect-only -q
531 tests collected
```

## The five groups

```
$ python3 -m pytest -o addopts="" -q --tb=no -p no:cacheprovider $(ls tests/test_*.py | sed -n '1,19p')
169 passed in 59.84s
```

```
$ python3 -m pytest -o addopts="" -q --tb=no -p no:cacheprovider $(ls tests/test_*.py | sed -n '20,28p')
120 passed in 17.79s
```

```
$ python3 -m pytest -o addopts="" -q --tb=no -p no:cacheprovider $(ls tests/test_*.py | sed -n '29,38p')
73 passed in 103.07s
```

```
$ python3 -m pytest -o addopts="" -q --tb=no -p no:cacheprovider $(ls tests/test_*.py | sed -n '39,47p')
56 passed in 17.29s
```

```
$ python3 -m pytest -o addopts="" -q --tb=no -p no:cacheprovider $(ls tests/test_*.py | sed -n '48,57p')
113 passed in 24.29s
```

## Total

**531 passed, 0 failed, 0 skipped.** The five group counts are 169 + 120 + 73 + 56 + 113 = 531, which
matches both the collection count above and the `tests` job of CI run
[52329802617](https://github.com/zopair/SENTINEL/actions/runs/52329802617) on the same commit.

Wall-clock times differ between machines; the counts are what this record is for.
