"use strict";

function createSystemModule({ Machine, canonicalize }) {
  function canonicalPair(a, b) {
    return a <= b ? [a, b] : [b, a];
  }

  function isPartitionedPair(partitioned, a, b) {
    if (a === b || partitioned.length === 0) {
      return false;
    }
    const [lo, hi] = canonicalPair(a, b);
    for (let i = 0; i < partitioned.length; i++) {
      if (partitioned[i][0] === lo && partitioned[i][1] === hi) {
        return true;
      }
    }
    return false;
  }

  const DEFAULT_MAX_IN_FLIGHT = 8;

  function validateRate(name, value) {
    if (typeof value !== "number") {
      throw new TypeError(`Network.${name} rate must be a number`);
    }
    if (!Number.isFinite(value) || value < 0 || value > 1) {
      throw new RangeError(
        `Network.${name} rate must be finite and in 0.0..=1.0, got ${value}`
      );
    }
    return value;
  }

  function validateNonNegativeInt(name, value) {
    if (typeof value !== "number") {
      throw new TypeError(`Network.${name} must be an integer`);
    }
    if (!Number.isInteger(value) || value < 0) {
      throw new RangeError(`Network.${name} must be a non-negative integer, got ${value}`);
    }
    return value;
  }

  function canonicalizeNetworkBag(inFlight) {
    if (inFlight.length <= 1) {
      return inFlight.slice();
    }
    return inFlight
      .map((env) => ({ env, key: canonicalize(env) }))
      .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0))
      .map((item) => item.env);
  }

  class Network {
    constructor(options = {}) {
      if (!options || typeof options !== "object") {
        throw new TypeError("Network options must be an object");
      }
      const dropRate =
        options.dropRate === undefined ? 0.0 : validateRate("drop", options.dropRate);
      const duplicateRate =
        options.duplicateRate === undefined
          ? 0.0
          : validateRate("duplicate", options.duplicateRate);
      const rawReorder =
        options.reorder !== undefined ? options.reorder : options.reorderEnabled;
      const reorderEnabled = Boolean(rawReorder);
      const crashRate =
        options.crashRate === undefined ? 0.0 : validateRate("crash", options.crashRate);
      const partitionRate =
        options.partitionRate === undefined
          ? 0.0
          : validateRate("partition", options.partitionRate);
      const rawMaxInFlight =
        options.maxInFlight !== undefined ? options.maxInFlight : options.inFlightLimit;
      const inFlightLimit =
        rawMaxInFlight === undefined
          ? DEFAULT_MAX_IN_FLIGHT
          : validateNonNegativeInt("maxInFlight", rawMaxInFlight);
      const rawMaxFaults =
        options.maxFaults !== undefined ? options.maxFaults : options.faultLimit;
      const faultLimit =
        rawMaxFaults === undefined
          ? undefined
          : validateNonNegativeInt("maxFaults", rawMaxFaults);

      this.dropRate = dropRate;
      this.duplicateRate = duplicateRate;
      this.reorderEnabled = reorderEnabled;
      this.crashRate = crashRate;
      this.partitionRate = partitionRate;
      this.inFlightLimit = inFlightLimit;
      this.faultLimit = faultLimit;
      Object.freeze(this);
    }

    drop(rate) {
      return new Network({
        dropRate: validateRate("drop", rate),
        duplicateRate: this.duplicateRate,
        reorder: this.reorderEnabled,
        crashRate: this.crashRate,
        partitionRate: this.partitionRate,
        maxInFlight: this.inFlightLimit,
        maxFaults: this.faultLimit,
      });
    }

    duplicate(rate) {
      return new Network({
        dropRate: this.dropRate,
        duplicateRate: validateRate("duplicate", rate),
        reorder: this.reorderEnabled,
        crashRate: this.crashRate,
        partitionRate: this.partitionRate,
        maxInFlight: this.inFlightLimit,
        maxFaults: this.faultLimit,
      });
    }

    reorder(enabled) {
      return new Network({
        dropRate: this.dropRate,
        duplicateRate: this.duplicateRate,
        reorder: Boolean(enabled),
        crashRate: this.crashRate,
        partitionRate: this.partitionRate,
        maxInFlight: this.inFlightLimit,
        maxFaults: this.faultLimit,
      });
    }

    crash(rate) {
      return new Network({
        dropRate: this.dropRate,
        duplicateRate: this.duplicateRate,
        reorder: this.reorderEnabled,
        crashRate: validateRate("crash", rate),
        partitionRate: this.partitionRate,
        maxInFlight: this.inFlightLimit,
        maxFaults: this.faultLimit,
      });
    }

    partition(rate) {
      return new Network({
        dropRate: this.dropRate,
        duplicateRate: this.duplicateRate,
        reorder: this.reorderEnabled,
        crashRate: this.crashRate,
        partitionRate: validateRate("partition", rate),
        maxInFlight: this.inFlightLimit,
        maxFaults: this.faultLimit,
      });
    }

    maxFaults(limit) {
      return new Network({
        dropRate: this.dropRate,
        duplicateRate: this.duplicateRate,
        reorder: this.reorderEnabled,
        crashRate: this.crashRate,
        partitionRate: this.partitionRate,
        maxInFlight: this.inFlightLimit,
        maxFaults: validateNonNegativeInt("maxFaults", limit),
      });
    }

    maxInFlight(cap) {
      return new Network({
        dropRate: this.dropRate,
        duplicateRate: this.duplicateRate,
        reorder: this.reorderEnabled,
        crashRate: this.crashRate,
        partitionRate: this.partitionRate,
        maxInFlight: validateNonNegativeInt("maxInFlight", cap),
        maxFaults: this.faultLimit,
      });
    }
  }

  const util = Object.freeze({
    network: Object.freeze({
      clean() {
        return new Network();
      },
      flaky() {
        return new Network().drop(0.05).duplicate(0.02).reorder(true);
      },
      chaos() {
        return new Network()
          .drop(0.05)
          .duplicate(0.02)
          .reorder(true)
          .crash(0.01)
          .partition(0.02);
      },
    }),
  });

  class System extends Machine {
    constructor(network) {
      const net = network === undefined ? new Network() : network;
      if (!(net instanceof Network)) {
        throw new TypeError("System: `network` must be a Network instance");
      }
      super({
        init: {
          nodes: Object.create(null),
          network: [],
          partitioned: [],
          faultsUsed: 0,
        },
        transition: () => null,
        events: () => [],
        phase: () => "running",
      });
      this._network = net;
      this._nodes = new Map();
      this._crashHandlers = new Map();
      this._routes = new Map();
      this._nodeExternal = new Map();
      this._built = false;
    }

    _ensureMutable() {
      if (this._built) {
        throw new Error(
          "Cannot modify System topology (node/route/external) after building"
        );
      }
    }

    node(id, machine, opts) {
      this._ensureMutable();
      if (typeof id !== "string" || id.length === 0) {
        throw new TypeError(`System node id must be a non-empty string, got ${JSON.stringify(id)}`);
      }
      if (!(machine instanceof Machine)) {
        throw new TypeError(`System node ${JSON.stringify(id)} must be a Machine`);
      }
      if (this._nodes.has(id)) {
        throw new Error(`Duplicate System node ${JSON.stringify(id)}`);
      }
      let onCrash;
      let normalizedExt;
      if (opts !== undefined && opts !== null) {
        if (typeof opts !== "object" || Array.isArray(opts)) {
          throw new TypeError(`System node options for ${JSON.stringify(id)} must be an object`);
        }
        if (opts.onCrash !== undefined) {
          if (typeof opts.onCrash !== "function") {
            throw new TypeError(`onCrash for node ${JSON.stringify(id)} must be a function`);
          }
          onCrash = opts.onCrash;
        }
        if (opts.externalEvents !== undefined) {
          if (typeof opts.externalEvents === "function") {
            normalizedExt = opts.externalEvents;
          } else if (Array.isArray(opts.externalEvents)) {
            normalizedExt = opts.externalEvents.slice();
          } else {
            throw new TypeError(
              `externalEvents for node ${JSON.stringify(id)} must be an array or function`
            );
          }
        }
      }
      this._nodes.set(id, machine);
      if (onCrash !== undefined) {
        this._crashHandlers.set(id, onCrash);
      }
      if (normalizedExt !== undefined) {
        this._nodeExternal.set(id, normalizedExt);
      }
      return this;
    }

    route(from, fn) {
      this._ensureMutable();
      if (typeof from !== "string" || from.length === 0) {
        throw new TypeError(`System route sender must be a non-empty string, got ${JSON.stringify(from)}`);
      }
      if (typeof fn !== "function") {
        throw new TypeError(`System route handler for ${JSON.stringify(from)} must be a function`);
      }
      let list = this._routes.get(from);
      if (!list) {
        list = [];
        this._routes.set(from, list);
      }
      list.push(fn);
      return this;
    }

    external(id, events) {
      this._ensureMutable();
      if (typeof id !== "string" || id.length === 0) {
        throw new TypeError(`System external node id must be a non-empty string, got ${JSON.stringify(id)}`);
      }
      if (typeof events === "function") {
        this._nodeExternal.set(id, events);
      } else if (Array.isArray(events)) {
        this._nodeExternal.set(id, events.slice());
      } else {
        throw new TypeError(
          `external events for node ${JSON.stringify(id)} must be an array or function`
        );
      }
      return this;
    }

    _build() {
      if (this._built) {
        return;
      }
      if (this._nodes.size === 0) {
        throw new RangeError(
          "System requires at least one node registered via .node(id, machine)"
        );
      }

      const sortedIds = Array.from(this._nodes.keys()).sort();
      const nodeMachines = new Map(this._nodes);
      const crashHandlers = new Map(this._crashHandlers);
      const routesMap = new Map();
      for (const [sender, handlers] of this._routes.entries()) {
        if (!nodeMachines.has(sender)) {
          throw new Error(`System: route references unknown sender node ${JSON.stringify(sender)}`);
        }
        routesMap.set(sender, handlers.slice());
      }
      const nodeExtMap = new Map();
      for (const [nid, ext] of this._nodeExternal.entries()) {
        if (!nodeMachines.has(nid)) {
          throw new Error(`System: external references unknown node ${JSON.stringify(nid)}`);
        }
        nodeExtMap.set(nid, ext);
      }
      const hasExplicitExternal = nodeExtMap.size > 0;

      const initNodes = Object.create(null);
      for (const nid of sortedIds) {
        const m = nodeMachines.get(nid);
        if (m instanceof System) {
          m._build();
        }
        Object.defineProperty(initNodes, nid, {
          value: { state: m._init, alive: true },
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }

      function cloneNodesWith(nodes, nid, value) {
        const copy = Object.create(null);
        for (let i = 0; i < sortedIds.length; i++) {
          const id = sortedIds[i];
          Object.defineProperty(copy, id, {
            value: id === nid ? value : nodes[id],
            enumerable: true,
            writable: true,
            configurable: true,
          });
        }
        return copy;
      }

      function cloneNodes(nodes) {
        const copy = Object.create(null);
        for (let i = 0; i < sortedIds.length; i++) {
          const id = sortedIds[i];
          Object.defineProperty(copy, id, {
            value: nodes[id],
            enumerable: true,
            writable: true,
            configurable: true,
          });
        }
        return copy;
      }

      const net = this._network;
      const maxInFlight = net.inFlightLimit;
      const maxFaults = net.faultLimit;
      const allowDrop = net.dropRate > 0.0;
      const allowDup = net.duplicateRate > 0.0;
      const allowReorder = net.reorderEnabled;
      const allowCrash = net.crashRate > 0.0;
      const allowPartition = net.partitionRate > 0.0;

      function canFault(faultsUsed) {
        return maxFaults === undefined || faultsUsed < maxFaults;
      }

      function nextFaults(faultsUsed) {
        return maxFaults !== undefined ? faultsUsed + 1 : 0;
      }

      function finalizeNet(inFlight) {
        return allowReorder ? canonicalizeNetworkBag(inFlight) : inFlight;
      }

      function collectRouted(sender, effects) {
        const handlers = routesMap.get(sender);
        if (!handlers || handlers.length === 0) {
          return [];
        }
        const out = [];
        for (let i = 0; i < effects.length; i++) {
          for (let h = 0; h < handlers.length; h++) {
            const routed = handlers[h](effects[i]);
            if (!routed) continue;
            for (const pair of routed) {
              const dest = pair[0];
              if (!nodeMachines.has(dest)) {
                throw new Error(
                  `System: route returned unknown destination node ${JSON.stringify(dest)}`
                );
              }
              out.push({ from: sender, to: dest, event: pair[1] });
            }
          }
        }
        return out;
      }

      function sysTransition(state, event) {
        if (!event || typeof event !== "object") {
          return null;
        }
        const { nodes, network: inFlight, partitioned, faultsUsed } = state;

        switch (event.type) {
          case "inject": {
            const { to, event: ev } = event;
            if (!nodeMachines.has(to)) return null;
            const node = nodes[to];
            if (!node || !node.alive) return null;
            const m = nodeMachines.get(to);
            const res = m._transition(node.state, ev, m._ctx);
            if (res === null || res === undefined) return null;
            const [nextNodeState, effects] = res;
            const effectsArr =
              effects === undefined || effects === null ? [] : Array.from(effects);
            const routed = collectRouted(to, effectsArr);
            if (inFlight.length + routed.length > maxInFlight) {
              return null;
            }
            const nextNodes = cloneNodesWith(nodes, to, { state: nextNodeState, alive: true });
            const nextNet = finalizeNet(inFlight.concat(routed));
            return [
              { nodes: nextNodes, network: nextNet, partitioned: partitioned.slice(), faultsUsed },
              effectsArr.map((eff) => [to, eff]),
            ];
          }

          case "deliver": {
            const idx = event.index;
            if (!Number.isInteger(idx) || idx < 0 || idx >= inFlight.length) return null;
            const env = inFlight[idx];
            if (!allowReorder) {
              for (let i = 0; i < idx; i++) {
                if (inFlight[i].from === env.from && inFlight[i].to === env.to) {
                  return null;
                }
              }
            }
            if (isPartitionedPair(partitioned, env.from, env.to)) return null;
            if (!nodeMachines.has(env.to)) return null;
            const node = nodes[env.to];
            if (!node || !node.alive) return null;
            const m = nodeMachines.get(env.to);
            const res = m._transition(node.state, env.event, m._ctx);
            if (res === null || res === undefined) {
              const nextNet = inFlight.slice();
              nextNet.splice(idx, 1);
              return [
                {
                  nodes: cloneNodes(nodes),
                  network: finalizeNet(nextNet),
                  partitioned: partitioned.slice(),
                  faultsUsed,
                },
                [],
              ];
            }
            const [nextNodeState, effects] = res;
            const effectsArr =
              effects === undefined || effects === null ? [] : Array.from(effects);
            const routed = collectRouted(env.to, effectsArr);
            if (inFlight.length - 1 + routed.length > maxInFlight) {
              return null;
            }
            const nextNet = inFlight.slice();
            nextNet.splice(idx, 1);
            nextNet.push(...routed);
            const nextNodes = cloneNodesWith(nodes, env.to, {
              state: nextNodeState,
              alive: true,
            });
            return [
              {
                nodes: nextNodes,
                network: finalizeNet(nextNet),
                partitioned: partitioned.slice(),
                faultsUsed,
              },
              effectsArr.map((eff) => [env.to, eff]),
            ];
          }

          case "drop": {
            const idx = event.index;
            if (
              !allowDrop ||
              !canFault(faultsUsed) ||
              !Number.isInteger(idx) ||
              idx < 0 ||
              idx >= inFlight.length
            ) {
              return null;
            }
            const nextNet = inFlight.slice();
            nextNet.splice(idx, 1);
            return [
              {
                nodes: cloneNodes(nodes),
                network: finalizeNet(nextNet),
                partitioned: partitioned.slice(),
                faultsUsed: nextFaults(faultsUsed),
              },
              [],
            ];
          }

          case "duplicate": {
            const idx = event.index;
            if (
              !allowDup ||
              !canFault(faultsUsed) ||
              !Number.isInteger(idx) ||
              idx < 0 ||
              idx >= inFlight.length ||
              inFlight.length >= maxInFlight
            ) {
              return null;
            }
            const nextNet = inFlight.slice();
            nextNet.splice(idx + 1, 0, { ...inFlight[idx] });
            return [
              {
                nodes: cloneNodes(nodes),
                network: finalizeNet(nextNet),
                partitioned: partitioned.slice(),
                faultsUsed: nextFaults(faultsUsed),
              },
              [],
            ];
          }

          case "crash": {
            const nid = event.node;
            if (!allowCrash || !canFault(faultsUsed) || !nodeMachines.has(nid)) return null;
            const node = nodes[nid];
            if (!node || !node.alive) return null;
            const handler = crashHandlers.get(nid);
            const crashedState = handler ? handler(node.state) : node.state;
            const nextNodes = cloneNodesWith(nodes, nid, { state: crashedState, alive: false });
            return [
              {
                nodes: nextNodes,
                network: inFlight.slice(),
                partitioned: partitioned.slice(),
                faultsUsed: nextFaults(faultsUsed),
              },
              [],
            ];
          }

          case "restart": {
            const nid = event.node;
            if (!allowCrash || !nodeMachines.has(nid)) return null;
            const node = nodes[nid];
            if (!node || node.alive) return null;
            const nextNodes = cloneNodesWith(nodes, nid, { state: node.state, alive: true });
            return [
              {
                nodes: nextNodes,
                network: inFlight.slice(),
                partitioned: partitioned.slice(),
                faultsUsed,
              },
              [],
            ];
          }

          case "partition": {
            const { a, b } = event;
            if (
              !allowPartition ||
              !canFault(faultsUsed) ||
              a === b ||
              !nodeMachines.has(a) ||
              !nodeMachines.has(b)
            ) {
              return null;
            }
            if (isPartitionedPair(partitioned, a, b)) return null;
            const pair = canonicalPair(a, b);
            const nextPart = partitioned.concat([pair]).sort((p1, p2) =>
              p1[0] !== p2[0] ? (p1[0] < p2[0] ? -1 : 1) : p1[1] < p2[1] ? -1 : p1[1] > p2[1] ? 1 : 0
            );
            return [
              {
                nodes: cloneNodes(nodes),
                network: inFlight.slice(),
                partitioned: nextPart,
                faultsUsed: nextFaults(faultsUsed),
              },
              [],
            ];
          }

          case "heal": {
            const { a, b } = event;
            if (!allowPartition || a === b) return null;
            if (!isPartitionedPair(partitioned, a, b)) return null;
            const [lo, hi] = canonicalPair(a, b);
            const nextPart = partitioned.filter((p) => !(p[0] === lo && p[1] === hi));
            return [
              {
                nodes: cloneNodes(nodes),
                network: inFlight.slice(),
                partitioned: nextPart,
                faultsUsed,
              },
              [],
            ];
          }

          default:
            return null;
        }
      }

      function sysEvents(state) {
        const evts = [];
        const { nodes, network: inFlight, partitioned, faultsUsed } = state;
        const faultsAllowed = canFault(faultsUsed);

        if (hasExplicitExternal) {
          for (let i = 0; i < sortedIds.length; i++) {
            const nid = sortedIds[i];
            const src = nodeExtMap.get(nid);
            if (src === undefined) continue;
            const node = nodes[nid];
            if (!node || !node.alive) continue;
            const items = typeof src === "function" ? src(node.state) : src;
            for (const ev of items) {
              evts.push({ type: "inject", to: nid, event: ev });
            }
          }
        }

        const envKeys = allowReorder ? inFlight.map(canonicalize) : null;

        if (allowReorder) {
          for (let idx = 0; idx < inFlight.length; idx++) {
            if (idx > 0 && envKeys[idx] === envKeys[idx - 1]) continue;
            const env = inFlight[idx];
            const node = nodeMachines.has(env.to) ? nodes[env.to] : undefined;
            if (node && node.alive && !isPartitionedPair(partitioned, env.from, env.to)) {
              evts.push({ type: "deliver", index: idx });
            }
          }
        } else {
          const seenLinks = new Set();
          for (let idx = 0; idx < inFlight.length; idx++) {
            const env = inFlight[idx];
            const linkKey = JSON.stringify([env.from, env.to]);
            if (seenLinks.has(linkKey)) continue;
            seenLinks.add(linkKey);
            const node = nodeMachines.has(env.to) ? nodes[env.to] : undefined;
            if (node && node.alive && !isPartitionedPair(partitioned, env.from, env.to)) {
              evts.push({ type: "deliver", index: idx });
            }
          }
        }

        if (faultsAllowed && allowDrop) {
          for (let idx = 0; idx < inFlight.length; idx++) {
            if (allowReorder && idx > 0 && envKeys[idx] === envKeys[idx - 1]) continue;
            evts.push({ type: "drop", index: idx });
          }
        }

        if (faultsAllowed && allowDup && inFlight.length < maxInFlight) {
          for (let idx = 0; idx < inFlight.length; idx++) {
            if (allowReorder && idx > 0 && envKeys[idx] === envKeys[idx - 1]) continue;
            evts.push({ type: "duplicate", index: idx });
          }
        }

        if (allowCrash) {
          for (let i = 0; i < sortedIds.length; i++) {
            const nid = sortedIds[i];
            if (nodes[nid].alive) {
              if (faultsAllowed) {
                evts.push({ type: "crash", node: nid });
              }
            } else {
              evts.push({ type: "restart", node: nid });
            }
          }
        }

        if (allowPartition) {
          for (let i = 0; i < sortedIds.length; i++) {
            for (let j = i + 1; j < sortedIds.length; j++) {
              const a = sortedIds[i];
              const b = sortedIds[j];
              if (isPartitionedPair(partitioned, a, b)) {
                evts.push({ type: "heal", a, b });
              } else if (faultsAllowed) {
                evts.push({ type: "partition", a, b });
              }
            }
          }
        }

        return evts;
      }

      function sysIsTerminal(state) {
        if (state.network.length > 0) return false;
        for (let i = 0; i < sortedIds.length; i++) {
          const nid = sortedIds[i];
          const node = state.nodes[nid];
          if (!node.alive) return false;
          const termFn = nodeMachines.get(nid)._terminal;
          if (!termFn || !termFn(node.state)) {
            return false;
          }
        }
        return true;
      }

      function sysPhase(state) {
        if (sysIsTerminal(state)) return "terminal";
        let anyCrashed = false;
        for (let i = 0; i < sortedIds.length; i++) {
          if (!state.nodes[sortedIds[i]].alive) {
            anyCrashed = true;
            break;
          }
        }
        const anyPart = state.partitioned.length > 0;
        if (anyCrashed && anyPart) return "degraded";
        if (anyCrashed) return "crashed";
        if (anyPart) return "partitioned";
        return "running";
      }

      const hasChildStateKey = sortedIds.some(
        (nid) => nodeMachines.get(nid)._stateKey !== undefined
      );
      const sysStateKey = hasChildStateKey
        ? (state) => {
            const keyedNodes = Object.create(null);
            for (let i = 0; i < sortedIds.length; i++) {
              const nid = sortedIds[i];
              const node = state.nodes[nid];
              const keyFn = nodeMachines.get(nid)._stateKey;
              Object.defineProperty(keyedNodes, nid, {
                value: {
                  state: keyFn ? keyFn(node.state) : node.state,
                  alive: node.alive,
                },
                enumerable: true,
                writable: true,
                configurable: true,
              });
            }
            return {
              nodes: keyedNodes,
              network: state.network,
              partitioned: state.partitioned,
              faultsUsed: state.faultsUsed,
            };
          }
        : undefined;

      this._init = {
        nodes: initNodes,
        network: [],
        partitioned: [],
        faultsUsed: 0,
      };
      this._transition = sysTransition;
      this._events = sysEvents;
      this._phase = sysPhase;
      this._terminal = sysIsTerminal;
      this._stateKey = sysStateKey;
      this._fuzzNetwork = net;
      this._built = true;
    }

    toMachine() {
      this._build();
      return this;
    }

    verify(opts) {
      this._build();
      return super.verify(opts);
    }

    graph(maxStates) {
      this._build();
      return super.graph(maxStates);
    }

    replay(trace) {
      this._build();
      return super.replay(trace);
    }

    actor(driverOrOptions, options) {
      this._build();
      return super.actor(driverOrOptions, options);
    }
  }

  return { Network, System, util };
}

module.exports = { createSystemModule };
