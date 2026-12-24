# Real-packet lab

Three containers on a private Docker network, watched by `talos sensor` on the
network's bridge. It makes real packets between containers on this machine. It
does not detect anything: the only verdicts are from the two Suricata rules in
`lab.rules`, written to match the lab's own traffic.

## Needs

Linux, Docker usable without sudo, iproute2, and the images `zeek/zeek:8.2.1`
and `jasonish/suricata:latest`. Nothing is pulled.

## Run

    python tests/web/lab/lab.py --out /tmp/lab-logs --suricata            # one round
    python tests/web/lab/lab.py --out /tmp/lab-logs --suricata --every 5  # until Ctrl-C

To watch it, run `talos web --logs /tmp/lab-logs` in another terminal.

From Python (`tests/web/lab` on `sys.path`):

    with Lab() as lab:
        lab.iface, lab.subnet, lab.ips      # bridge, its /24, server/client/scanner
        lab.start_sensor(out)               # returns once sensor.json says "running"
        lab.generate()
        lab.stop_sensor()                   # also done on exit

## What it sends

| From    | To server                                                  |
|---------|------------------------------------------------------------|
| client  | 3 HTTP GETs on port 80, one with `TALOS-LAB-MARKER` in the URL |
| client  | TCP echo on 7000, UDP echo on 9000                         |
| scanner | TCP connect to ports 1-60, all closed                      |

Other rows can appear in `conn.log`: the host's own mDNS and IPv6 chatter on the
bridge is real traffic too.

## How long records take to appear

Measured on this laptop, seconds after the traffic starts (three runs):

| Record                              | Delay       |
|-------------------------------------|-------------|
| Suricata alert in `eve.json`        | 0.3 to 0.9  |
| TCP, closed or refused, in `conn.log` | 6.1 to 6.5 |
| ICMP in `conn.log`                  | 10.1 to 10.3 |
| UDP in `conn.log`                   | 11.2 to 11.3 |

Zeek writes a record when it considers a connection over: 5 s after a TCP close
or refusal, and after 10 s of silence for UDP and ICMP (the sensor lowers Zeek's
default of 60 s). A TCP connection that stays open is not written until it ends
or the sensor stops. The sensor took 6.5 to 7.5 s from launch to "running".

Starting a sensor on a directory used before moves the old `conn.log` and
`eve.json` to `conn.log.1` and `eve.json.1`; anything older is overwritten.

## Isolation and cleanup

The network is `--internal`, on the first free `10.213.x.0/24`. Containers and
network carry the label `talos-lab=1` and are removed by id on exit, after an
error, Ctrl-C or SIGTERM. SIGKILL skips that. To find leftovers:

    docker ps -a --filter label=talos-lab
    docker network ls --filter label=talos-lab
    docker ps --filter label=talos.sensor.out    # sensor containers

Check they are not from a lab that is still running before removing them.

## Test

    python -m pytest tests/web/test_sensor.py

`test_lab_end_to_end` is the real one (25 to 45 s here, skipped without Docker or the
images). The rest use a fake `docker` and need no daemon.
