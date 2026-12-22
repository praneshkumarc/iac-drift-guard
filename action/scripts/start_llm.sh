#!/usr/bin/env bash
# Start the fine-tuned model on this machine's CPU with llama.cpp's OpenAI-compatible
# server (Docker image pinned by digest), downloading the GGUF file once into MODEL_DIR.
#
# env: MODEL_REPO, MODEL_FILE, MODEL_REVISION (Hugging Face repo, file, commit/branch)
#      MODEL_SHA256 (optional: verify the file), HF_TOKEN (optional: private repo)
#      MODEL_DIR (default ~/.cache/drift-guard-model), LLM_PORT (default 8080)
#      LLM_CPUS (optional docker --cpus limit), GITHUB_OUTPUT (set by Actions)
set -euo pipefail

# llama.cpp v1.2.0 server, linux/amd64 + linux/arm64 (same release as the build used for evals).
IMAGE="ghcr.io/ggml-org/llama.cpp:server-v1.2.0@sha256:e3f7294ef852457f7eaebcd34bf021e26a5d3433d5f8f01183787debd3e109ca"
NAME="drift-guard-llm"
MODEL_DIR="${MODEL_DIR:-$HOME/.cache/drift-guard-model}"
PORT="${LLM_PORT:-8080}"
model="$MODEL_DIR/$MODEL_FILE"

download() {
  local url="https://huggingface.co/${MODEL_REPO}/resolve/${MODEL_REVISION}/${MODEL_FILE}"
  local auth=()
  echo "Downloading $MODEL_REPO/$MODEL_FILE@$MODEL_REVISION"
  if [[ -n "${HF_TOKEN:-}" ]]; then
    auth=(--header "Authorization: Bearer $HF_TOKEN")
  fi
  curl --fail --location --retry 3 --silent --show-error ${auth[@]+"${auth[@]}"} -o "$model.part" "$url"
  mv "$model.part" "$model"
}

checksum_ok() {
  [[ -z "${MODEL_SHA256:-}" ]] && return 0
  local sum=(sha256sum)
  command -v sha256sum >/dev/null || sum=(shasum -a 256)
  actual="$("${sum[@]}" "$model" | cut -d' ' -f1)"
  [[ "$actual" == "$MODEL_SHA256" ]]
}

mkdir -p "$MODEL_DIR"
own_cache=false   # only ever delete files from our own cache, never one the user supplied
[[ "$MODEL_DIR" == "$HOME/.cache/drift-guard-model" ]] && own_cache=true
actual=""
if [[ ! -s "$model" ]]; then
  own_cache=true
  download
elif [[ "$own_cache" == "true" ]] && ! checksum_ok; then
  echo "Cached $MODEL_FILE is damaged or outdated; downloading it again"
  rm -f "$model"
  download
fi
if ! checksum_ok; then
  echo "::error::$MODEL_FILE has SHA-256 $actual, expected model_sha256 $MODEL_SHA256"
  if [[ "$own_cache" == "true" ]]; then rm -f "$model"; fi
  exit 1
fi
[[ -n "${MODEL_SHA256:-}" ]] && echo "SHA-256 verified"

docker rm -f "$NAME" >/dev/null 2>&1 || true
cpus=()
if [[ -n "${LLM_CPUS:-}" ]]; then
  cpus=(--cpus "$LLM_CPUS")
fi
# -np 1: one slot gets the whole context (the default splits -c across parallel slots).
docker run -d --name "$NAME" ${cpus[@]+"${cpus[@]}"} -p "127.0.0.1:$PORT:8080" \
  -v "$MODEL_DIR:/models:ro" "$IMAGE" \
  -m "/models/$MODEL_FILE" --host 0.0.0.0 --port 8080 -c 4096 -np 1 --jinja >/dev/null

echo "Waiting for the model server to load"
for _ in $(seq 1 150); do
  if curl --silent --fail "http://127.0.0.1:$PORT/health" >/dev/null; then
    echo "base_url=http://127.0.0.1:$PORT/v1" >> "${GITHUB_OUTPUT:-/dev/null}"
    echo "Model server ready on 127.0.0.1:$PORT"
    exit 0
  fi
  if [[ "$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" != "true" ]]; then
    break
  fi
  sleep 2
done
echo "::error::model server did not become healthy"
docker logs --tail 50 "$NAME" || true
exit 1
