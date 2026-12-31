# Road data

hen, 2026-12-31: the routes to a meeting point (the app's docs/screens/location.md, "Meeting") are worked out **on each
phone**, by Valhalla inside the app, and each phone downloads the roads once from its own server. So this server never
learns where anyone is or goes: it hands the same public file to everyone.

## Where it comes from

`.github/workflows/roads.yml` makes it, on GitHub's machines, on the 2nd of each month and by hand (Actions › Road data ›
Run workflow; from main only):

1. OpenStreetMap's data of Israel and Palestine, Geofabrik's `israel-and-palestine-latest.osm.pbf`, checked by its MD5.
2. Valhalla's own image (`ghcr.io/valhalla/valhalla`, pinned by its digest) makes the tiles from it and packs them into
   one tar with an index at its start (`valhalla_build_extract`), which a phone reads in place, never unpacked.
3. A walk in Tel Aviv, a drive to Jerusalem and one from Ramallah to Nablus are planned from the tar. Without a way, nothing is published.
4. A release `roads-<version>` of this repository, the version its day and the run's number (`2027-01-02.7`), with
   `roads-<version>.tar` and `SHA256SUMS`. It is never the repository's "latest". The three newest stay.

The image's version is that of the Valhalla in the app's `valhalla-mobile` (0.6.6 has 3.9.2). Raise both together.

GitHub stops the schedules of a public repository after 60 days without a commit. The phones then go on with the roads
they have; run it once by hand to turn it on again.

The data is © OpenStreetMap contributors, under the Open Database License; the release says so, and so does every map
in the app.

## On the server

Package `roads`. At start and each hour the server reads its repository's releases and takes the `roads-*` one that was
published last and has both files. If it is another one than it has, it downloads the tar into `roads/` as `.part`, and
only when its size and SHA-256 are right gives it its name and writes `roads/roads.json` (version, size, SHA-256). Until
then the one before is served, and a failed download is tried again the next hour. Old files are deleted at the look
after that. A restart goes on with what is in the folder.

| config.json | Default | |
|---|---|---|
| `road_data` | `chencohensolutions/push-to-talk-server-go` | The GitHub repository (owner/name) whose `roads-*` releases are followed; `"none"` turns it off (`roadData` null, no `/roads/`). |
| `roads_dir` | `roads` | The folder it is kept in. |

## For the phones

Both need an enrolled phone's certificate, as everything but enrolling does.

- `roadData` (`graph/schema/roads.graphql`): `version`, `size` and `sha256`, or null when there is none.
- `GET /roads/<version>`: the tar, with `Range`, so a download that was cut goes on from where it was. 404: the server
  has another version by now, and the phone asks `roadData` again and starts over.

Phones aren't pushed for a new version: a phone asks when a meeting needs the roads.
