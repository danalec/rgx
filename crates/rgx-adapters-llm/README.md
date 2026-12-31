# rgx-adapters-llm

Model-file adapters for machine-learning artefacts. They never extract
weights — a multi-gigabyte payload of floats is useless to a text search
— they extract the metadata around them: tensors, shapes, hyperparameters
and architecture strings. That is what an agent grepping a model zoo
actually wants.

## What it claims

| adapter | extensions |
|---|---|
| `gguf` | gguf |
| `safetensors` | safetensors, sft, st |
| `onnx` | onnx |
| `tflite` | tflite |
| `coreml` | mlmodel |
| `sentencepiece` | spm, model |
| `npy` | npy |
| `protobuf` | pb, model |
| `tiktoken` | tiktoken |
| `keras` | keras |
| `torch` | pt, pt2, pth, ptl, bin |
| `pickle` | pkl, pickle |

All of them declare `Reach::Reveal`: a model file is not text ripgrep can
read.

## How it works

Each adapter checks its own shape before parsing — the `GGUF` magic, the
`\x93NUMPY` header, the tiktoken first line, the plausibility of a
protobuf's opening key — and declines rather than producing a guess. GGUF
is read as a header plus its key/value metadata, where strings are
u64-length prefixed and array values are a u32 type, a u64 length and the
elements. The `onnx` adapter walks ONNX `ModelProto` and `GraphProto`
payloads of any size directly from the protobuf v3 wire format, reporting
IR version, producer, opsets, metadata properties, graph I/O, operators,
initializer tensors and DAG topology (`depth`, `components`, `max_fanout`,
`roots`, `sinks`) while skipping binary weight blobs in O(1). The
`tflite` adapter walks FlatBuffers `TFL3` tables to report model version,
metadata, subgraph I/O, operators, tensors and DAG topology without reading
weight buffers, and `safetensors` validates headers via SIMD UTF-8 while
reporting `safetensors.layers` alongside `tensor.*` facts. `coreml` reads
`CoreML.Specification.Model` inputs, outputs,
metadata and architecture variant, and `sentencepiece` decodes
`ModelProto` vocabulary pieces and trainer specs (declining generic
`.model` protobufs so `protobuf` still catches them). The protobuf arm
walks raw wire fields without a schema, so it reports what the field
structure says rather than what a descriptor file would have named.

The container formats are handed back for recursion instead of being
parsed here: `keras` is a zip and returns `Outcome::Members`, and `torch`
and `pickle` unpack the same container, so a checkpoint saved as a zip is
walked rather than treated as opaque bytes.

## Licence

AGPL-3.0-only (commercial license available — see `LICENSE-COMMERCIAL.md`). See [LICENSE-AGPL-3.0](https://github.com/danalec/rgx/blob/main/crates/rgx-adapters-llm/LICENSE-AGPL-3.0), and the
repository's [COPYING](https://github.com/danalec/rgx/blob/main/COPYING) for what the licence covers and what
it does not.
