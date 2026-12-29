# A logbook nobody can secretly change

Many systems keep a log: who logged in, who changed a setting, who deleted a file. But what if somebody with full access changes the log itself? You'd open it later and everything would look normal.

This project is a log where that gets noticed. **If you change even one letter of an old entry, everyone who has been watching can prove it.** The same idea protects the certificates behind the padlock in your browser.

## The trick: fingerprints of fingerprints

A **hash** turns any text into a short code, like a fingerprint. The same text always gives the same code. Change one letter and the code is completely different.

Now build a tree:

```
                 root
              /        \
        H(a,b)          H(c,d)
        /    \          /    \
       a      b        c      d
```

At the bottom, every log entry gets a fingerprint. Then two fingerprints together get a new one, and so on, until there's only one left at the top, the **root**. This is called a **Merkle tree**.

If someone changes entry `b`, its fingerprint changes. So the one above changes too, and finally the root. One short code protects the whole log.

## What you can prove with it

**"My entry is in there."** You don't need the whole log for this. You only need the neighbours on the way up. With a million entries, that's about 20 fingerprints. You calculate your way to the top and check that you get the same root.

**"Nothing old was changed."** The log can also prove that the version with 1,000 entries is the one with 900 plus 100 new ones.

**"The log really said this."** The root is signed with a digital signature, so the log can't deny it later.

## And if the log itself lies?

A clever cheat could keep *two* logs and show each person a different one. Both look fine on their own.

So I built **auditors**: separate programs that watch the log and tell each other which root they saw. If two auditors have different signed roots for the same size, the log has been caught. It's like two friends comparing what somebody told each of them.

## Try it yourself

```bash
git clone https://github.com/ralegionc/merkle-audit-log
cd merkle-audit-log
pip install -r requirements-dev.txt
python demo.py
```

The demo adds entries, proves one, and then tampers with the log so you can watch it being caught. `python demo_splitview.py` shows the log that tells two different stories. `python -m pytest` runs the tests.

## What it can't do

- **It doesn't prevent changes. It reveals them.** Someone has to be watching.
- **It doesn't know if an entry is true.** If somebody writes down something false, it's kept safely, false as it is.
- **The secret key is just a file on the disk.** In a real company, it would have to be in special hardware.

## Finding your way around the code

| File | What it does |
|---|---|
| `merkle_log/hashing.py` | The fingerprints |
| `merkle_log/tree.py` | The tree and both proofs |
| `merkle_log/cached_tree.py` | The same, but fast |
| `merkle_log/api.py` | The web service |
| `auditor/auditor.py` | The program that watches |
| `auditor/gossip.py` | How auditors compare notes |

Start with `demo.py`, then `tree.py`.

## Want the details?

The [technical write-up](docs/TECHNICAL.md) has the web API, the network of auditors and how it was tested. The rules follow the internet standard RFC 6962.
