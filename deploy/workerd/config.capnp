using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [
    (
      name = "twenty",
      worker = .twentyWorker,
    ),
    (
      name = "artifacts-disk",
      disk = (
        path = "/data/r2",
        writable = true,
      ),
    ),
    (
      name = "do-disk",
      disk = (
        path = "/data/do",
        writable = true,
      ),
    ),
  ],

  sockets = [
    (
      name = "http",
      address = "*:8787",
      http = (),
      service = "twenty",
    ),
  ],
);

const twentyWorker :Workerd.Worker = (
  modules = [
    (
      name = "worker",
      esModule = embed "build/worker/shim.mjs",
    ),
    (
      name = "index_bg.wasm",
      wasm = embed "build/worker/index_bg.wasm",
    ),
    (
      name = "index_bg.js",
      esModule = embed "build/worker/index_bg.js",
    ),
  ],

  compatibilityDate = "2025-01-01",

  durableObjectNamespaces = [
    (
      className = "ArtifactDO",
      uniqueKey = "twenty-artifact-do-v1",
    ),
  ],
  durableObjectStorage = (
    localDisk = "do-disk",
  ),

  bindings = [
    (
      name = "TWENTY_BASE_DOMAIN",
      fromEnvironment = "TWENTY_BASE_DOMAIN",
    ),
    (
      name = "TWENTY_TOKEN",
      fromEnvironment = "TWENTY_TOKEN",
    ),
    (
      name = "TWENTY_SIGNING_SECRET",
      fromEnvironment = "TWENTY_SIGNING_SECRET",
    ),
    # Optional: set to an empty string when custom-domain allowlist checks are unused.
    (
      name = "TWENTY_DOMAIN_ALLOW_SECRET",
      fromEnvironment = "TWENTY_DOMAIN_ALLOW_SECRET",
    ),
    (
      name = "ARTIFACT_DO",
      durableObjectNamespace = "ArtifactDO",
    ),
    # R2 bucket binding for `env.bucket("ARTIFACTS")`.
    # Points to the local disk service by default; for full R2 API semantics
    # in self-hosted workerd, point this to an R2-compatible sidecar service.
    (
      name = "ARTIFACTS",
      r2Bucket = "artifacts-disk",
    ),
  ],
);
