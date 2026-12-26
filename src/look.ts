// What CSS can't do alone: messages with "Undo" and a menu that works with the keyboard.

const UNDO_TIME = 5000;
const SHORT_TIME = 4000;

// One element for all messages, so a new one replaces the one before at once.
const bar = document.createElement("div");
bar.className = "banner";
bar.popover = "manual";
bar.setAttribute("role", "status");
let timer = 0;
let isShown = false;
let gone: (() => void) | undefined;
let hold = () => {};
let goOn = () => {};
// Only a mouse can rest on it. A finger never "leaves", and the message would stay for ever.
bar.addEventListener("pointerenter", (ev) => ev.pointerType === "mouse" && hold());
bar.addEventListener("pointerleave", (ev) => ev.pointerType === "mouse" && goOn());
bar.addEventListener("focusin", () => hold());
bar.addEventListener("focusout", () => goOn());

function clearMessage() {
  clearTimeout(timer);
  isShown = false;
  if (bar.matches(":popover-open")) bar.hidePopover();
  const done = gone;
  gone = undefined;
  done?.();
}

/** Inside the dialog that is open, or it could not be clicked. */
function placeMessage() {
  (document.querySelector("dialog:modal") ?? document.body).append(bar);
  bar.showPopover();
}

// The dialog goes, the message stays for the rest of its time.
document.addEventListener(
  "close",
  (ev) => {
    if ((ev.target as Element).contains(bar) && isShown) placeMessage();
  },
  true,
);

/** `onGone` runs once the message is gone and "Undo" was not pressed. */
export function showMessage(text: string, undo?: () => void, onGone?: () => void) {
  clearMessage();
  const words = document.createElement("span");
  words.textContent = text;
  bar.replaceChildren(words);
  if (undo) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = "Undo";
    button.onclick = () => {
      gone = undefined;
      clearMessage();
      undo();
    };
    bar.append(button);
  }
  gone = onGone;
  isShown = true;
  placeMessage();
  const wait = () => {
    clearTimeout(timer);
    timer = window.setTimeout(clearMessage, undo ? UNDO_TIME : SHORT_TIME);
  };
  // Nobody loses "Undo" while on the way to it.
  hold = () => clearTimeout(timer);
  goOn = () => {
    if (isShown) wait();
  };
  wait();
}

export interface MenuItem {
  text: string;
  action: () => void;
  /** Left out for what can't be on or off. */
  checked?: boolean;
}

/** The button opens and closes its menu. `items` is a function, so the menu is right each time. */
export function menuButton(button: HTMLButtonElement, items: () => MenuItem[]) {
  let open: HTMLElement | null = null;
  let pressedWhileOpen = false;
  button.setAttribute("aria-haspopup", "menu");
  button.setAttribute("aria-expanded", "false");
  // The press closes an open menu by itself; the click after it must not open the menu again.
  button.addEventListener("pointerdown", () => (pressedWhileOpen = open !== null), true);
  button.addEventListener("keydown", () => (pressedWhileOpen = false));
  button.addEventListener("click", () => {
    if (pressedWhileOpen) {
      pressedWhileOpen = false;
      return;
    }
    const menu = document.createElement("div");
    menu.className = "menu";
    menu.popover = "auto";
    menu.setAttribute("role", "menu");
    const entries = items().map((item) => {
      const entry = document.createElement("button");
      entry.type = "button";
      entry.textContent = item.text;
      entry.setAttribute("role", item.checked === undefined ? "menuitem" : "menuitemcheckbox");
      if (item.checked !== undefined) entry.setAttribute("aria-checked", String(item.checked));
      entry.onclick = () => {
        menu.hidePopover();
        item.action();
      };
      return entry;
    });
    menu.append(...entries);
    menu.addEventListener("beforetoggle", (ev) => {
      const opens = (ev as ToggleEvent).newState === "open";
      open = opens ? menu : null;
      button.setAttribute("aria-expanded", String(opens));
    });
    menu.addEventListener("toggle", (ev) => {
      if ((ev as ToggleEvent).newState === "closed") menu.remove();
    });
    menu.addEventListener("keydown", (ev) => {
      const at = entries.indexOf(document.activeElement as HTMLButtonElement);
      const next = { ArrowDown: (at + 1) % entries.length, ArrowUp: at - 1, Home: 0, End: -1 }[ev.key];
      if (next === undefined) return;
      ev.preventDefault();
      entries.at(next)?.focus();
    });
    document.body.append(menu);
    menu.showPopover();
    const place = button.getBoundingClientRect();
    const { width, height } = menu.getBoundingClientRect();
    menu.style.left = `${Math.max(8, Math.min(place.right - width, innerWidth - width - 8))}px`;
    menu.style.top = `${Math.max(8, Math.min(place.bottom + 4, innerHeight - height - 8))}px`;
    entries[0]?.focus();
  });
}
