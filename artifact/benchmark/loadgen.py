"""
Open-loop workload generator for the north-bound ingestion path.

Version 1 issued each update only after the previous response, so a slow
response delayed the next arrival (coordinated omission) and the offered load
silently dropped under stress. Here arrivals are scheduled in advance from the
arrival process; a pool of worker threads with persistent HTTP/1.1 connections
issues them. Latency is reported two ways:

``latency_ms``   completion minus *scheduled* time: includes any queueing in the
                 generator, i.e. what a sensor that must emit on time sees;
``service_ms``   completion minus actual send time.

Each update carries ``sendTs`` (the actual send time) so that the consumer can
compute the end-to-end latency of the notification it triggers.

Arrival processes: ``constant``, ``poisson`` and ``mmpp`` (the three-state MMPP
of the baseline evaluation). Several processes can share the load; for the MMPP
they share the Markov chain seed (one global rate schedule) and draw independent
Poisson arrivals at rate lambda/P, whose superposition is the intended process.
"""
import http.client
import json
import multiprocessing as mp
import queue
import random
import threading
import time
import urllib.parse

from benchmark.mmpp import MMPP


def entity_id(index, prefix="eroad"):
    return f"urn:ngsi-ld:TrafficFlowObserved:{prefix}-{index:05d}"


def entity_body(index, nb_attributes=5, bytes_per_attribute=5, prefix="eroad"):
    body = {"id": entity_id(index, prefix), "type": "TrafficFlowObserved",
            "sendTs": {"type": "Property", "value": 0.0}}
    for attribute in range(nb_attributes):
        body[f"attr{attribute}"] = {"type": "Property", "value": "x" * bytes_per_attribute}
    return body


def _arrivals(spec, duration, seed, share, nshares):
    """Yield scheduled offsets (seconds from start) for this share of the load."""
    rng = random.Random(seed * 1000 + share)
    kind = spec["kind"]
    if kind == "constant":
        rate = spec["rate"] / nshares
        t = (share / nshares) / spec["rate"] if spec["rate"] else 0.0
        while t < duration:
            yield t
            t += 1.0 / rate
    elif kind == "poisson":
        rate = spec["rate"] / nshares
        t = rng.expovariate(rate)
        while t < duration:
            yield t
            t += rng.expovariate(rate)
    elif kind == "piecewise":
        # Poisson arrivals with a piecewise-constant rate: segments are
        # [(end_offset, rate), ...]; memorylessness makes restarting at each
        # boundary exact.
        t = 0.0
        for end, rate in spec["segments"]:
            end = min(end, duration)
            share_rate = rate / nshares
            while t < end:
                gap = rng.expovariate(share_rate) if share_rate > 0 else end - t
                if t + gap >= end:
                    t = end
                    break
                t += gap
                yield t
    elif kind == "mmpp":
        chain = MMPP(spec["lambdas"], spec["transitions"], seed=seed)  # shared schedule
        # Pre-compute the rate schedule at 1 Hz, then draw Poisson arrivals at
        # rate/nshares within each second.
        rates = []
        for second in range(int(duration) + 1):
            chain.elapsed = float(second)
            while chain.elapsed >= chain.next_transition:
                chain._step()
                chain.next_transition += chain.step_seconds
            rates.append(chain.rate)
        t = 0.0
        while t < duration:
            rate = rates[int(t)] / nshares
            gap = rng.expovariate(rate)
            if int(t + gap) != int(t):          # crossing a rate boundary: restart there
                t = float(int(t) + 1)
                continue
            t += gap
            if t < duration:
                yield t
    else:
        raise ValueError(f"unknown arrival process {kind}")


def _worker(base, headers, jobs, results, nb_attributes, bytes_per_attribute, prefix):
    parts = urllib.parse.urlsplit(base)
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=10)
    filler = {f"attr{a}": {"type": "Property", "value": "y" * bytes_per_attribute}
              for a in range(nb_attributes)}
    while True:
        job = jobs.get()
        if job is None:
            break
        t_sched, index = job
        now = time.time()
        if now < t_sched:
            time.sleep(t_sched - now)
        t_send = time.time()
        body = dict(filler)
        body["sendTs"] = {"type": "Property", "value": t_send}
        data = json.dumps(body).encode()
        path = f"/ngsi-ld/v1/entities/{entity_id(index, prefix)}/attrs"
        status = 0
        for attempt in (0, 1):
            try:
                conn.request("PATCH", path, body=data, headers=headers)
                response = conn.getresponse()
                response.read()
                status = response.status
                break
            except (http.client.HTTPException, OSError):
                conn.close()
                conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=10)
                status = 0
        t_done = time.time()
        results.append((t_sched, t_send, t_done, status, index))
    conn.close()


def _run_share(args):
    (base, token, spec, duration, seed, share, nshares, entities, workers,
     nb_attributes, bytes_per_attribute, prefix, start_at) = args
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    jobs = queue.Queue()
    results = []
    threads = [threading.Thread(target=_worker, args=(base, headers, jobs, results,
                                                      nb_attributes, bytes_per_attribute,
                                                      prefix), daemon=True)
               for _ in range(workers)]
    for thread in threads:
        thread.start()
    mine = [i for i in range(entities) if i % nshares == share] or list(range(entities))
    count = 0
    # Jobs are released just ahead of their scheduled time so that the queue
    # depth reflects real backlog, not the whole run.
    for offset in _arrivals(spec, duration, seed, share, nshares):
        t_sched = start_at + offset
        lead = t_sched - time.time() - 0.002
        if lead > 0:
            time.sleep(lead)
        jobs.put((t_sched, mine[count % len(mine)]))
        count += 1
    for _ in threads:
        jobs.put(None)
    for thread in threads:
        thread.join(timeout=60)
    return results


def run(base, token, spec, duration, seed=1, entities=50, processes=1, workers=8,
        nb_attributes=5, bytes_per_attribute=5, prefix="eroad", start_delay=0.5,
        start_at=None):
    """Drive the ingestion path; returns a list of
    ``(t_sched, t_send, t_done, status, entity_index)`` tuples. ``start_at``
    (absolute time) overrides ``start_delay``."""
    start_at = start_at if start_at is not None else time.time() + start_delay
    args = [(base, token, spec, duration, seed, share, processes, entities, workers,
             nb_attributes, bytes_per_attribute, prefix, start_at)
            for share in range(processes)]
    if processes == 1:
        return _run_share(args[0])
    ctx = mp.get_context("fork")
    with ctx.Pool(processes) as pool:
        parts = pool.map(_run_share, args)
    return [row for part in parts for row in part]


def _async_target(out, args, kwargs):
    out.put(run(*args, **kwargs))


def run_async(base, token, spec, duration, start_at, **kwargs):
    """Run :func:`run` in a separate (spawned) process, so that the generator's
    threads do not compete with the consumers' timestamps for the interpreter
    lock. ``start_at`` is absolute and must leave time for the process to start
    (about 1 s). Returns a handle for :func:`collect`."""
    ctx = mp.get_context("spawn")
    out = ctx.Queue()
    kwargs = dict(kwargs, start_at=start_at)
    # Not a daemon: a multi-process generator creates its own worker processes,
    # which daemonic processes may not do.
    process = ctx.Process(target=_async_target, args=(out, (base, token, spec, duration), kwargs),
                          daemon=False)
    process.start()
    return process, out


def collect(handle, timeout=600):
    process, out = handle
    rows = out.get(timeout=timeout)
    process.join(timeout=10)
    return rows


def provision(base, token, entities, nb_attributes=5, bytes_per_attribute=5, prefix="eroad"):
    """Create (or reset) the sensor entities; returns the number now present."""
    from security.service import HttpClient
    client = HttpClient(timeout=10)
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    ok = 0
    for index in range(entities):
        status, _, _ = client.json("POST", f"{base}/ngsi-ld/v1/entities",
                                   entity_body(index, nb_attributes, bytes_per_attribute, prefix),
                                   headers)
        if status in (201, 409):
            ok += 1
    return ok
