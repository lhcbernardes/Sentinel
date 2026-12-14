---
name: Sentinel-RS
description: Network panel that reads like the record card of a trail camera.
colors:
  moss: "#16382d"
  moss-raised: "#24483c"
  moss-text: "#cfe0d3"
  lime: "#d9f06a"
  leaf: "#24714f"
  leaf-wash: "#d7eadb"
  hunter-orange: "#f0641e"
  orange-ink: "#1d0d04"
  orange-text: "#9c3406"
  orange-wash: "#ffe0ce"
  ground: "#e6ece3"
  panel: "#fafcf8"
  line: "#d3ddd1"
  line-strong: "#7f9486"
  ink: "#14231c"
  ink-soft: "#44594d"
typography:
  body:
    fontFamily: "Schibsted Grotesk, sans-serif"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.45
rounded:
  panel: "10px"
  control: "6px"
components:
  decision:
    backgroundColor: "{colors.hunter-orange}"
    textColor: "{colors.orange-ink}"
    rounded: "{rounded.panel}"
  decision-calm:
    backgroundColor: "{colors.moss}"
    textColor: "{colors.moss-text}"
    rounded: "{rounded.panel}"
  nav-current:
    backgroundColor: "{colors.lime}"
    textColor: "{colors.ink}"
    rounded: "{rounded.control}"
---

# Design System: Sentinel-RS

## Overview

**Creative North Star: "The Trail Camera"**

The panel reads like the record card of a trail camera: who passed, when, and what to do about it. A sentence answers first, the record supports it, and one block asks for a decision when there is one.

It is a field instrument, not a control room. The previous look (neon cyan and purple, glass, glowing charts) was rejected by the owner and must not return.

**Key Characteristics:**
- The page title is the answer, not the name of the screen, on the overview.
- One font family, few sizes, tabular data in plain tables.
- Orange is rare, so it means something.
- Screens say plainly when an option has no effect yet.

## Colors

Field tones: moss, pale ground and leaf green, with one safety color.

### Primary
- **Moss** (#16382d): menu, primary buttons, calm decision block, sign-in background.
- **Lime** (#d9f06a): where you are in the menu; text selection.
- **Leaf** (#24714f): activity bars, charts, checked boxes.

### Secondary
- **Hunter Orange** (#f0641e): the block that needs a decision, the last hour when someone is insisting, focus ring. Text on it is Orange Ink (#1d0d04).
- **Orange Text** (#9c3406) on **Orange Wash** (#ffe0ce): notices, urgent labels, errors.

### Neutral
- **Ground** (#e6ece3), **Panel** (#fafcf8), **Line** (#d3ddd1), **Ink** (#14231c), **Soft Ink** (#44594d).

### Named Rules
**The Orange Rule.** Orange appears only where a person must decide, or where something is wrong.

## Typography

**Display and Body Font:** Schibsted Grotesk (variable, served by the program). Hierarchy comes from weight and size, never from a second family.

### Hierarchy
- **Headline** (650, tight tracking): one per screen.
- **Title** (650): panel headings.
- **Body** (400, 1rem, 1.45, up to 70ch).
- **Label** (550, .9375rem): field names; help text in Soft Ink.

## Layout

Fixed 228px menu and a fluid column. Main content and decision sit side by side, and stack below 1080px with an urgent decision first. Below 800px the menu becomes a top bar and tables scroll sideways inside their panel.

## Elevation & Depth

Flat. Depth comes from the panel over the ground. Only short messages (toasts) cast a shadow: `0 8px 24px rgb(20 35 28 / .25)`.

## Shapes

Softly rounded panels (10px) and controls (6px). Labels are pills. Panels are never placed inside panels.

## Components

- **Trap strip (signature):** 24 bars, one per hour, the total at the end. A trap that is off says why in place of the bars.
- **Decision block (signature):** a question as heading, the reason, two buttons. Orange when someone is over the limit, moss when there is nothing to decide.
- **Buttons:** moss for the main action, outline for the rest. Destructive actions ask again in the same button.
- **Tables:** one line per record, hairline separators, a sentence in place of empty tables.
- **Notice:** orange wash with an outline icon; heading states the fact, text states what to do.
- **Navigation:** text only, lime for the current screen.

## Do's and Don'ts

### Do:
- **Do** write the answer first and the detail after.
- **Do** pair every color with a word; state is never color alone.
- **Do** show intruder data as plain text.

### Don't:
- **Don't** use orange for decoration.
- **Don't** use neon, glass, gradients on text or emoji as icons.
- **Don't** load fonts, scripts or images from another server.
- **Don't** show something as active when it is not.
