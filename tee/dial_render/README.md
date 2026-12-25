# Graph Page Renderer (`tee/dial_render/`)

Draws `dial.html`, the offline graph page of a finished build. It uses only the Python standard library.

| Path | Role |
|---|---|
| `dial_pkg/dial_explorer.py` | Reads a finished graph database (SQLite) and builds the page. `render_dial_html(db_path, ...)` is the entry point, and the file also runs from the command line. |
| `dial_pkg/dial_explorer_ui.py` | The CSS and JavaScript that go into the page |
| `tests/` | Unit tests, and checks that the page loads nothing from the network |

The page is one self-contained file. It makes no network requests and loads no third-party assets.

The worker draws the page in [`tee/gen_perimeter/page.py`](../gen_perimeter/page.py), in a jail with no connections. This package imports none of the closed extraction code.

## Tests

From the repository root:

```bash
PYTHONPATH="$PWD:$PWD/tee:$PWD/tee/dial_render" python3 -m pytest tee/dial_render/tests -q
```
