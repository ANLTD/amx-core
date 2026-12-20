# Specification examples, v0.2

`examples.json` is `examples/examples.json` of [ANLTD/amx-protocol](https://github.com/ANLTD/amx-protocol) at tag `v0.2`, unchanged. The conformance tests (`conformance_test.go`) check this package against it.

To update for a new version of the specification, add a folder for that tag:

```
git -C ../amx-protocol show v0.3:examples/examples.json > testdata/amx-protocol-v0.3/examples.json
```
