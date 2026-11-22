"""Build the embedded viewer using the release bundle shipped with go-mitmproxy v1.9.5."""
import argparse
from hashlib import sha256
from pathlib import Path
from shutil import copyfile, copytree

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("upstream", type=Path, help="v1.9.5 web/client/build/assets directory")
parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parents[1] / "build")
args = parser.parse_args()
client = Path(__file__).resolve().parents[1]
js = (args.upstream / "index-DBYjaXAB.js").read_bytes()
if sha256(js).hexdigest() != "ead7303c3c2add4ff35a29a3f14db59782b5a157a1d7c8eabf6d883f5d404c49":
    raise SystemExit("unexpected upstream bundle checksum")

# Retain React and the stock table, row and resizers. Replace the upstream App,
# which opens a control WebSocket, with the read-only journal entry point.
prefix, split, _ = js.partition(b"class vy extends zt.Component")
if not split:
    raise SystemExit("upstream App boundary missing")
exports = b"export {zt as React,Th as ReactDOM,Po as Table,Nn as Resizer,fv as FlowPreview,uy as ResizerItem};\n"
assets = args.out / "assets"
assets.mkdir(parents=True, exist_ok=True)
(assets / "upstream-runtime.js").write_bytes(prefix + exports)
css = "index-Bg-Pyro0.css"
copyfile(args.upstream / css, assets / css)
copyfile(client / "offline/journal.js", assets / "journal.js")
copytree(client / "src/journal", assets, dirs_exist_ok=True)
copytree(client / "public", args.out, dirs_exist_ok=True)
page = (client / "index.html").read_text()
page = page.replace('src="/src/index.tsx"', 'src="/assets/journal.js"')
styles = f'    <link rel="stylesheet" href="/assets/{css}">\n    <link rel="stylesheet" href="/assets/journal.css">\n'
(args.out / "index.html").write_text(page.replace("  </head>", styles + "  </head>"))
