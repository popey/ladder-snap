## Ladder snap

[![ladder](https://snapcraft.io/ladder/badge.svg)](https://snapcraft.io/ladder)
[![ladder](https://snapcraft.io/ladder/trending.svg?name=0)](https://snapcraft.io/ladder)

Selfhosted alternative to 12ft.io. and 1ft.io bypass paywalls with
a proxy ladder and remove CORS headers from any URL

This snap runs on port 8080, so once installed, point your browser at
http://localhost:8080 - or whatever host it's running on.
  
This snap is maintained by the Alan Pope, and is not
necessarily endorsed or officially maintained by the upstream developers.

[![Get it from the Snap Store](https://snapcraft.io/static/images/badges/en/snap-store-black.svg)](https://snapcraft.io/ladder)

## Installed service validation

The recipe pins the release's upstream commit and includes that revision in
`usr/share/ladder/upstream-revision`. The existing daily updater changes version
and commit together, rejecting moved current tags and version downgrades.

The configuration hook rejects invalid port numbers and requires a nonempty
username and password separated by exactly one colon when Basic Auth is set.
Validation happens before the service restart, and error messages omit the
credential value.

CI builds and reviews the strict snap, then tests it in a disposable Ubuntu 24.04
runner. The installed test compares metadata, full recipe, source and artifact
identity; checks enforced AppArmor; and requests the home page plus API/raw
responses from a test-owned loopback HTTP origin. It observes sustained service
health before additional restarts, respecting the runner's normal start limit.
It verifies rejected settings
leave the running service unchanged, authentication, port changes, restart and
shutdown. Settings are sent through [snapd's local API](https://snapcraft.io/docs/how-to-guides/snap-development/use-the-rest-api/)
so test credentials do not appear in process arguments or retained evidence.
Only test-owned content is requested. The test clears its settings and stops
the service afterward; it refuses an installation with existing settings.

Run local regressions with `python3 -O -m unittest discover -s scripts`.
Python YAML is required. Runtime coverage is amd64 only; Store publication is
separate from these checks.
