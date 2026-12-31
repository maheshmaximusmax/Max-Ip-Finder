/*
 * Max Ip Finder — Apple-inspired Liquid Glass Optics & Physics Engine
 * 100% offline, zero dependencies, compositor-friendly, sleeps at 0% idle CPU.
 *
 * Implements:
 *   1. SwiftUI Spring(response, dampingRatio) damped harmonic oscillator
 *   2. UIScrollView logarithmic rubber-banding & volume-conserving squash/stretch
 *   3. Schlick Fresnel reflectance R(θ) = R0 + (1 - R0)(1 - cos θ)^5 (glass IOR n = 1.50)
 *   4. Snell's Law convex squircle bezel displacement map (SVG <feDisplacementMap>)
 *   5. Velocity-projected flick-to-dismiss on Inspector Drawer
 *   6. Sliding glass droplet indicator for segmented controls & click ripples
 *   7. Scroll-edge optical compression lens + wheel overscroll rubber-banding
 */
(() => {
  "use strict";

  const REDUCED_MOTION = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const IOR_AIR = 1.0;
  const IOR_GLASS = 1.50;
  const R0 = Math.pow((IOR_AIR - IOR_GLASS) / (IOR_AIR + IOR_GLASS), 2); // 0.04 for crown glass
  const RUBBER_C = 0.55; // Apple UIScrollView exact rubber-band constant

  // ---- Mathematical Laws & Formulas ----

  function clamp(v, lo, hi) {
    return v < lo ? lo : v > hi ? hi : v;
  }

  /** Apple UIScrollView logarithmic rubber-band stretch formula */
  function rubberBand(offset, dimension = 120, constant = RUBBER_C) {
    if (offset === 0 || dimension <= 0) return 0;
    const sign = offset < 0 ? -1 : 1;
    const abs = Math.abs(offset);
    return sign * (1.0 - 1.0 / ((abs * constant) / dimension + 1.0)) * dimension;
  }

  /** Schlick's approximation for Fresnel reflection on glass (n1=1.0, n2=1.5) */
  function schlickFresnel(cosTheta) {
    const c = clamp(cosTheta, 0, 1);
    return R0 + (1 - R0) * Math.pow(1 - c, 5);
  }

  /** Snell's Law refracted ray lateral shift for a convex surface normal */
  function snellOffset(nx, ny, nz, thickness = 18) {
    const n1 = IOR_AIR;
    const n2 = IOR_GLASS;
    const eta = n1 / n2;
    const cosI = clamp(nz, 0.001, 1);
    const sin2T = eta * eta * (1 - cosI * cosI);
    if (sin2T >= 1) return [nx * thickness, ny * thickness];
    const cosT = Math.sqrt(1 - sin2T);
    const k = eta * cosI - cosT;
    // Refracted xy vector relative to surface normal
    const rx = -eta * nx + k * nx;
    const ry = -eta * ny + k * ny;
    return [rx * thickness, ry * thickness];
  }

  /** Signed distance to rounded box centered at (0,0) with half-extents (bx,by) and radius r */
  function sdRoundedBox(px, py, bx, by, r) {
    const qx = Math.abs(px) - bx + r;
    const qy = Math.abs(py) - by + r;
    const outX = Math.max(qx, 0);
    const outY = Math.max(qy, 0);
    return Math.hypot(outX, outY) + Math.min(Math.max(qx, qy), 0) - r;
  }

  /** Generate real Snell-refracted squircle bezel displacement map via offscreen canvas */
  function initSnellDisplacementFilter() {
    if (REDUCED_MOTION) return;
    const feImg = document.getElementById("lgDispImage");
    if (!feImg) return;
    try {
      const size = 128;
      const canvas = document.createElement("canvas");
      canvas.width = size;
      canvas.height = size;
      const ctx = canvas.getContext("2d");
      if (!ctx) return;

      const img = ctx.createImageData(size, size);
      const data = img.data;
      const half = size / 2;
      const radius = 26;
      const bezel = 18;
      const eps = 1.0;

      const heightAt = (x, y) => {
        const d = sdRoundedBox(x - half, y - half, half - 1, half - 1, radius);
        if (d > 0) return 0;
        const inset = Math.min(-d, bezel) / bezel; // 0 at outer rim -> 1 at flat interior
        // Apple-style convex squircle surface profile: (1 - (1 - u)^4)^(1/4)
        return Math.pow(Math.max(0, 1 - Math.pow(1 - inset, 4)), 0.25);
      };

      for (let y = 0; y < size; y++) {
        for (let x = 0; x < size; x++) {
          const hL = heightAt(x - eps, y);
          const hR = heightAt(x + eps, y);
          const hU = heightAt(x, y - eps);
          const hD = heightAt(x, y + eps);
          const dhdx = (hR - hL) / (2 * eps);
          const dhdy = (hD - hU) / (2 * eps);
          const invLen = 1 / Math.hypot(dhdx, dhdy, 1);
          const nx = -dhdx * invLen;
          const ny = -dhdy * invLen;
          const nz = invLen;
          const [ox, oy] = snellOffset(nx, ny, nz, 1.0);
          const idx = (y * size + x) * 4;
          // Encode neutral=128 with signed displacement in R (X) and G (Y)
          data[idx] = clamp(Math.round(128 + ox * 185), 0, 255);
          data[idx + 1] = clamp(Math.round(128 + oy * 185), 0, 255);
          data[idx + 2] = 128;
          data[idx + 3] = 255;
        }
      }
      ctx.putImageData(img, 0, 0);
      const uri = canvas.toDataURL("image/png");
      feImg.setAttribute("href", uri);
      feImg.setAttributeNS("http://www.w3.org/1999/xlink", "href", uri);
    } catch {
      // Pure CSS backdrop-filter still provides full glass aesthetics
    }
  }

  // ---- SwiftUI Spring(response, dampingRatio) Scheduler ----

  const activeSprings = new Set();
  let rafId = 0;
  let lastTs = 0;

  function ensureLoop() {
    if (rafId || activeSprings.size === 0) return;
    lastTs = performance.now();
    rafId = requestAnimationFrame(tick);
  }

  function tick(now) {
    rafId = 0;
    const rawDt = (now - lastTs) / 1000;
    lastTs = now;
    const dt = clamp(rawDt, 0.001, 0.032);
    const subSteps = 2;
    const h = dt / subSteps;

    for (const s of Array.from(activeSprings)) {
      let alive = false;
      for (let i = 0; i < subSteps; i++) {
        if (s.step(h)) alive = true;
      }
      s.apply();
      if (!alive && s.isSettled()) {
        s.snap();
        s.apply();
        activeSprings.delete(s);
        if (s.onRest) s.onRest();
      }
    }
    if (activeSprings.size > 0) {
      rafId = requestAnimationFrame(tick);
    }
  }

  function makeSpring(initial, response = 0.32, dampingRatio = 0.72) {
    return {
      x: initial,
      v: 0,
      target: initial,
      response,
      dampingRatio,
      step(dt) {
        const w0 = (2 * Math.PI) / Math.max(0.06, this.response);
        const zeta = this.dampingRatio;
        const accel = -w0 * w0 * (this.x - this.target) - 2 * zeta * w0 * this.v;
        this.v += accel * dt;
        this.x += this.v * dt;
        return !this.isSettled();
      },
      isSettled() {
        return Math.abs(this.x - this.target) < 0.0015 && Math.abs(this.v) < 0.003;
      },
      snap() {
        this.x = this.target;
        this.v = 0;
      },
    };
  }

  // ---- Interactive Spring + Rubber-Band Stretch + Volume Conservation ----

  const glassBodyMap = new WeakMap();

  function attachElasticGlass(el, opts = {}) {
    if (!el || glassBodyMap.has(el)) return;
    const maxPull = opts.maxPull ?? 14;
    const maxStretch = opts.maxStretch ?? 0.095;
    const response = opts.response ?? 0.28;
    const damping = opts.damping ?? 0.58;
    const magnetic = opts.magnetic ?? 0.14;

    const sx = makeSpring(0, response, damping);
    const sy = makeSpring(0, response, damping);
    const sc = makeSpring(1, 0.22, 0.66);
    const rx = makeSpring(0, 0.34, 0.72); // subtle tilt X deg
    const ry = makeSpring(0, 0.34, 0.72); // subtle tilt Y deg
    const stx = makeSpring(0, 0.26, 0.62); // stretch intensity along pull axis

    let dragging = false;
    let startX = 0;
    let startY = 0;

    const controller = {
      step(h) {
        const a = sx.step(h);
        const b = sy.step(h);
        const c = sc.step(h);
        const d = rx.step(h);
        const e = ry.step(h);
        const f = stx.step(h);
        return a || b || c || d || e || f;
      },
      isSettled() {
        return sx.isSettled() && sy.isSettled() && sc.isSettled() && rx.isSettled() && ry.isSettled() && stx.isSettled();
      },
      snap() {
        sx.snap(); sy.snap(); sc.snap(); rx.snap(); ry.snap(); stx.snap();
      },
      apply() {
        const tx = sx.x;
        const ty = sy.x;
        const mag = Math.hypot(tx, ty);
        const stretchAmt = clamp(Math.max(stx.x, mag / 95), 0, maxStretch);
        // Volume-conserving squash & stretch (scaleX * scaleY ~ 1)
        const base = sc.x;
        let scaleX = base;
        let scaleY = base;
        if (mag > 0.2 && stretchAmt > 0.001) {
          const ax = Math.abs(tx) / mag;
          const ay = Math.abs(ty) / mag;
          const sPar = 1 + stretchAmt;
          const sPerp = Math.pow(sPar, -0.46);
          scaleX *= sPar * ax + sPerp * ay;
          scaleY *= sPar * ay + sPerp * ax;
        }
        if (Math.abs(tx) < 0.01 && Math.abs(ty) < 0.01 && Math.abs(base - 1) < 0.001 && Math.abs(rx.x) < 0.01 && Math.abs(ry.x) < 0.01) {
          el.style.transform = "";
          return;
        }
        const persp = opts.tilt ? `perspective(680px) rotateX(${rx.x.toFixed(2)}deg) rotateY(${ry.x.toFixed(2)}deg) ` : "";
        el.style.transform = `${persp}translate3d(${tx.toFixed(2)}px, ${ty.toFixed(2)}px, 0) scale(${scaleX.toFixed(4)}, ${scaleY.toFixed(4)})`;
      },
      wake() {
        if (REDUCED_MOTION) return;
        activeSprings.add(controller);
        ensureLoop();
      },
    };
    glassBodyMap.set(el, controller);

    el.addEventListener("pointermove", (e) => {
      if (REDUCED_MOTION || el.disabled) return;
      const r = el.getBoundingClientRect();
      if (!r.width || !r.height) return;
      const px = e.clientX - r.left;
      const py = e.clientY - r.top;
      const nx = clamp((px / r.width) * 2 - 1, -1, 1);
      const ny = clamp((py / r.height) * 2 - 1, -1, 1);

      // Update Schlick Fresnel lighting vars
      const dist = clamp(Math.hypot(nx, ny), 0, 1);
      const cosTheta = Math.sqrt(Math.max(0.05, 1 - dist * dist * 0.85));
      const fres = schlickFresnel(cosTheta);
      const angle = (Math.atan2(ny, nx) * 180) / Math.PI + 90;

      el.style.setProperty("--lg-mx", `${(px / r.width) * 100}%`);
      el.style.setProperty("--lg-my", `${(py / r.height) * 100}%`);
      el.style.setProperty("--lg-angle", `${angle.toFixed(1)}deg`);
      el.style.setProperty("--lg-fresnel", `${(0.28 + fres * 0.95).toFixed(3)}`);

      if (dragging) {
        return;
      } else {
        sx.target = nx * Math.min(maxPull, r.width * magnetic * 0.35);
        sy.target = ny * Math.min(maxPull * 0.7, r.height * magnetic * 0.45);
        if (opts.tilt) {
          rx.target = -ny * 4.5;
          ry.target = nx * 5.2;
        }
        stx.target = 0;
      }
      controller.wake();
    });

    el.addEventListener("pointerdown", (e) => {
      if (REDUCED_MOTION || el.disabled || e.button !== 0) return;
      dragging = true;
      startX = e.clientX;
      startY = e.clientY;
      sc.target = opts.pressScale ?? 0.94;
      stx.target = 0.025;
      spawnDroplet(el, e);
      controller.wake();
    });

    const release = () => {
      if (!dragging && sx.target === 0 && sy.target === 0 && sc.target === 1 && rx.target === 0 && ry.target === 0 && stx.target === 0) {
        return;
      }
      dragging = false;
      sx.target = 0;
      sy.target = 0;
      sc.target = 1;
      rx.target = 0;
      ry.target = 0;
      stx.target = 0;
      controller.wake();
    };

    window.addEventListener("pointermove", (e) => {
      if (!dragging || REDUCED_MOTION) return;
      const dx = e.clientX - startX;
      const dy = e.clientY - startY;
      sx.target = rubberBand(dx, maxPull * 1.6);
      sy.target = rubberBand(dy, maxPull * 1.3);
      stx.target = clamp(Math.hypot(sx.target, sy.target) / 100, 0, maxStretch);
      sc.target = 0.97;
      controller.wake();
    }, { passive: true });
    window.addEventListener("pointerup", release);
    window.addEventListener("pointercancel", release);
    el.addEventListener("pointerleave", () => {
      if (!dragging) release();
      el.style.setProperty("--lg-fresnel", "0");
    });
  }

  /** Concentric refracted glass droplet pulse on press */
  function spawnDroplet(el, e) {
    if (REDUCED_MOTION) return;
    const cs = getComputedStyle(el);
    if (cs.position === "static") return;
    const r = el.getBoundingClientRect();
    const x = e.clientX - r.left;
    const y = e.clientY - r.top;
    const size = Math.max(r.width, r.height) * 1.45;
    const drop = document.createElement("span");
    drop.className = "lg-droplet";
    drop.style.width = `${size}px`;
    drop.style.height = `${size}px`;
    drop.style.left = `${x - size / 2}px`;
    drop.style.top = `${y - size / 2}px`;
    el.appendChild(drop);
    drop.addEventListener("animationend", () => drop.remove(), { once: true });
    setTimeout(() => drop.remove(), 680);
  }

  // ---- Global Specular Tracking Across Glass Panels ----

  function initGlobalSpecular() {
    let scheduled = false;
    let lastX = 0;
    let lastY = 0;
    let tracked = [];

    const refresh = () => {
      tracked = Array.from(document.querySelectorAll(".lg-panel, .lg-card, .drawer, .modal, .toast"));
    };
    refresh();
    window.addEventListener("resize", refresh, { passive: true });

    const update = () => {
      scheduled = false;
      // Subtle parallax on ambient caustic mesh orbs behind glass
      const vw = window.innerWidth || 1;
      const vh = window.innerHeight || 1;
      const gx = (lastX / vw - 0.5) * 2;
      const gy = (lastY / vh - 0.5) * 2;
      if (!REDUCED_MOTION) {
        document.documentElement.style.setProperty("--lg-orb-x", `${(gx * 26).toFixed(1)}px`);
        document.documentElement.style.setProperty("--lg-orb-y", `${(gy * 22).toFixed(1)}px`);
      }

      for (const el of tracked) {
        if (el.classList.contains("hidden")) continue;
        const r = el.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) continue;
        const px = lastX - r.left;
        const py = lastY - r.top;
        const inside = px >= -80 && py >= -80 && px <= r.width + 80 && py <= r.height + 80;
        if (!inside) {
          el.style.setProperty("--lg-fresnel", "0.14");
          continue;
        }
        const nx = clamp((px / r.width) * 2 - 1, -1.2, 1.2);
        const ny = clamp((py / r.height) * 2 - 1, -1.2, 1.2);
        const cosT = Math.sqrt(Math.max(0.06, 1 - Math.min(1, nx * nx + ny * ny) * 0.72));
        const fres = schlickFresnel(cosT);
        const angle = (Math.atan2(ny, nx) * 180) / Math.PI + 90;
        el.style.setProperty("--lg-mx", `${px.toFixed(0)}px`);
        el.style.setProperty("--lg-my", `${py.toFixed(0)}px`);
        el.style.setProperty("--lg-angle", `${angle.toFixed(1)}deg`);
        el.style.setProperty("--lg-fresnel", `${(0.22 + fres * 0.85).toFixed(3)}`);
      }
    };

    document.addEventListener("pointermove", (e) => {
      lastX = e.clientX;
      lastY = e.clientY;
      if (!scheduled) {
        scheduled = true;
        requestAnimationFrame(update);
      }
    }, { passive: true });
  }

  // ---- Velocity-Stretching Sliding Glass Pill for Segmented Controls ----

  function initSegmentedGlass(container) {
    if (!container || container.dataset.lgSegReady) return;
    container.dataset.lgSegReady = "1";
    const thumb = document.createElement("span");
    thumb.className = "lg-seg-thumb";
    container.insertBefore(thumb, container.firstChild);

    const sx = makeSpring(0, 0.28, 0.68);
    const sw = makeSpring(0, 0.28, 0.72);
    let initialized = false;

    const segCtrl = {
      step(h) {
        const a = sx.step(h);
        const b = sw.step(h);
        return a || b;
      },
      isSettled() {
        return sx.isSettled() && sw.isSettled();
      },
      snap() {
        sx.snap();
        sw.snap();
      },
      apply() {
        // Stretch horizontally proportional to instantaneous spring velocity
        const velStretch = clamp(Math.abs(sx.v) / 2600, 0, 0.14);
        const sy = Math.pow(1 + velStretch, -0.42);
        thumb.style.width = `${Math.max(0, sw.x).toFixed(2)}px`;
        thumb.style.transform = `translate3d(${sx.x.toFixed(2)}px, 0, 0) scale(${(1 + velStretch).toFixed(3)}, ${sy.toFixed(3)})`;
      },
    };

    const sync = (instant = false) => {
      const active = container.querySelector(".seg-btn.active");
      if (!active) {
        thumb.style.opacity = "0";
        return;
      }
      const cRect = container.getBoundingClientRect();
      const bRect = active.getBoundingClientRect();
      if (!cRect.width || !bRect.width) return;
      thumb.style.opacity = "1";
      const tx = bRect.left - cRect.left - 2;
      const tw = bRect.width;
      if (!initialized || instant || REDUCED_MOTION) {
        sx.x = sx.target = tx;
        sx.v = 0;
        sw.x = sw.target = tw;
        sw.v = 0;
        segCtrl.apply();
        initialized = true;
      } else {
        sx.target = tx;
        sw.target = tw;
        activeSprings.add(segCtrl);
        ensureLoop();
      }
    };

    container._lgSyncSeg = sync;
    container.addEventListener("click", () => requestAnimationFrame(() => sync(false)));
    window.addEventListener("resize", () => sync(true), { passive: true });
    requestAnimationFrame(() => sync(true));
  }

  // ---- Scroll-Edge Refraction & Wheel Rubber-Band Overscroll ----

  function initScrollOverscroll() {
    const scroller = document.getElementById("gridScroll");
    const table = document.getElementById("devicesTable");
    const workspace = document.querySelector(".workspace");
    if (!scroller || !table || !workspace) return;

    const sy = makeSpring(0, 0.34, 0.62);
    let rawOver = 0;
    let resetTimer = 0;

    const scrollCtrl = {
      step(h) {
        return sy.step(h);
      },
      isSettled() {
        return sy.isSettled();
      },
      snap() {
        sy.snap();
      },
      apply() {
        const y = sy.x;
        if (Math.abs(y) < 0.08) {
          table.style.transform = "";
          workspace.style.setProperty("--lg-scroll-pull", "0");
          return;
        }
        const stretch = 1 + clamp(Math.abs(y) / 260, 0, 0.032);
        const sqX = Math.pow(stretch, -0.25);
        table.style.transformOrigin = y > 0 ? "50% 0%" : "50% 100%";
        table.style.transform = `translate3d(0, ${y.toFixed(2)}px, 0) scale(${sqX.toFixed(4)}, ${stretch.toFixed(4)})`;
        workspace.style.setProperty("--lg-scroll-pull", `${clamp(Math.abs(y) / 28, 0, 1).toFixed(3)}`);
      },
    };

    const updateEdgeLenses = () => {
      const top = scroller.scrollTop;
      const max = scroller.scrollHeight - scroller.clientHeight;
      workspace.classList.toggle("scrolled-top", top > 4);
      workspace.classList.toggle("scrolled-bottom", max > 4 && top < max - 4);
    };

    scroller.addEventListener("scroll", updateEdgeLenses, { passive: true });
    updateEdgeLenses();

    scroller.addEventListener("wheel", (e) => {
      if (REDUCED_MOTION) return;
      const atTop = scroller.scrollTop <= 0 && e.deltaY < 0;
      const atBot = scroller.scrollTop + scroller.clientHeight >= scroller.scrollHeight - 1 && e.deltaY > 0;
      if (!atTop && !atBot) return;
      rawOver = clamp(rawOver - e.deltaY * 0.42, -160, 160);
      sy.target = rubberBand(rawOver, 42);
      activeSprings.add(scrollCtrl);
      ensureLoop();
      clearTimeout(resetTimer);
      resetTimer = setTimeout(() => {
        rawOver = 0;
        sy.target = 0;
        activeSprings.add(scrollCtrl);
        ensureLoop();
      }, 90);
    }, { passive: true });
  }

  // ---- Inspector Drawer Rubber-Band Drag & Flick-to-Dismiss ----

  function initDrawerDrag() {
    const drawer = document.getElementById("deviceDrawer");
    const head = drawer ? drawer.querySelector(".drawer-head") : null;
    const closeBtn = document.getElementById("btnCloseDrawer");
    if (!drawer || !head || !closeBtn) return;

    const sx = makeSpring(0, 0.34, 0.72);
    let dragging = false;
    let startX = 0;
    let lastX = 0;
    let lastT = 0;
    let velX = 0;

    const dCtrl = {
      step(h) { return sx.step(h); },
      isSettled() { return sx.isSettled(); },
      snap() { sx.snap(); },
      apply() {
        if (Math.abs(sx.x) < 0.2) {
          drawer.style.transform = "";
          return;
        }
        const stretch = clamp(Math.abs(sx.x) / 620, 0, 0.04);
        drawer.style.transformOrigin = "100% 50%";
        drawer.style.transform = `translate3d(${sx.x.toFixed(1)}px, 0, 0) scaleX(${(1 + stretch).toFixed(4)})`;
      },
    };

    head.addEventListener("pointerdown", (e) => {
      if (REDUCED_MOTION || e.target.closest("button")) return;
      dragging = true;
      startX = lastX = e.clientX;
      lastT = performance.now();
      velX = 0;
      head.setPointerCapture?.(e.pointerId);
      head.classList.add("is-dragging");
    });

    head.addEventListener("pointermove", (e) => {
      if (!dragging) return;
      const now = performance.now();
      const dt = Math.max(4, now - lastT) / 1000;
      velX = (e.clientX - lastX) / dt;
      lastX = e.clientX;
      lastT = now;
      const dx = e.clientX - startX;
      // Pull left = rubber-band stretch, pull right = drag to dismiss
      sx.target = dx < 0 ? rubberBand(dx, 28) : dx;
      sx.x = sx.target;
      dCtrl.apply();
    });

    const endDrag = () => {
      if (!dragging) return;
      dragging = false;
      head.classList.remove("is-dragging");
      // Apple UIScrollView deceleration projection: x_proj = x + v * 0.14
      const projected = sx.x + velX * 0.14;
      if (projected > 150) {
        sx.x = sx.target = 0;
        drawer.style.transform = "";
        closeBtn.click();
      } else {
        sx.target = 0;
        sx.v = velX * 0.3;
        activeSprings.add(dCtrl);
        ensureLoop();
      }
    };

    head.addEventListener("pointerup", endDrag);
    head.addEventListener("pointercancel", endDrag);
  }

  // ---- Boot & Public Hook ----

  function attachAll() {
    initSnellDisplacementFilter();
    initGlobalSpecular();

    document.querySelectorAll(".scan-btn").forEach((el) => {
      attachElasticGlass(el, { maxPull: 13, maxStretch: 0.085, response: 0.27, damping: 0.54, magnetic: 0.16, tilt: true, pressScale: 0.945 });
    });
    document.querySelectorAll(".mode-btn, .btn-stop, .toolbar .btn, .titlebar .btn, .drawer-actions .btn, .driver-footer .btn").forEach((el) => {
      attachElasticGlass(el, { maxPull: 9, maxStretch: 0.07, response: 0.25, damping: 0.58, magnetic: 0.12, tilt: false, pressScale: 0.93 });
    });
    document.querySelectorAll(".seg-mini").forEach(initSegmentedGlass);

    initScrollOverscroll();
    initDrawerDrag();

    // Re-sync table copy buttons / droplets via delegation
    document.body.addEventListener("pointerdown", (e) => {
      const btn = e.target.closest("#devicesBody .btn, .ref-ip-btn");
      if (btn) spawnDroplet(btn, e);
    }, { passive: true });
  }

  window.LiquidGlass = {
    refreshSegments() {
      document.querySelectorAll(".seg-mini").forEach((el) => {
        if (el._lgSyncSeg) requestAnimationFrame(() => el._lgSyncSeg(false));
      });
    },
    rubberBand,
    schlickFresnel,
    snellOffset,
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", attachAll);
  } else {
    attachAll();
  }
})();
