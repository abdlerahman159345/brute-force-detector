# Brute Force Detector

A small Python script that reads an ssh auth log and points out IPs that keep
failing to log in over and over in a short time. I wrote it while studying
cybersecurity to understand what password guessing actually looks like in a
log file, instead of just reading about it.

No dependencies, standard library only. It just reads the log, nothing gets
sent anywhere.

## The idea

One or two failed logins is someone fat fingering their password. Ten failed
logins in five minutes from the same IP, each with a different username, is
somebody guessing. The script slides a time window over every IP's failed
attempts and flags the ones that go over the threshold.

It also warns you if an IP that was guessing passwords managed to log in
successfully afterwards, because that is the one you actually need to worry
about.

## Usage

```
python3 detector.py sample_auth.log
```

A sample log is included so you can try it right away. Output looks like:

```
31 login events, 27 failed
threshold: 5 failures within 10 minutes

suspicious IPs: 2

203.0.113.44
  attempts   : 19 failed logins
  worst burst: 11 failures in 10 min
  users tried: admin, oracle, pi, root, test, ubuntu
  ...
  WARNING: this IP also logged in successfully
```

On a real server the log is usually `/var/log/auth.log` (Debian/Ubuntu) or
`/var/log/secure` (CentOS/RHEL):

```
sudo python3 detector.py /var/log/auth.log
```

## Options

- `--threshold N` failures needed to flag an IP (default 5)
- `--window N` size of the time window in minutes (default 10)
- `--year YYYY` auth.log lines carry no year, the current one is assumed
- `--json` print the alerts as json, for piping into something else

## Tests

```
python3 -m unittest test_detector
```
