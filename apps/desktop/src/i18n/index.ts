import { createContext, useContext } from "react";
import { en } from "./en";
import { zh, type MessageKey } from "./zh";

export type { MessageKey };
export type Lang = "zh-CN" | "en";
export const LANGS: Lang[] = ["zh-CN", "en"];
export type Params = Record<string, string | number>;
export type T = (key: MessageKey, params?: Params) => string;

const DICTS: Record<Lang, Record<MessageKey, string>> = { "zh-CN": zh, en };

/** Looks up `key` and substitutes `{name}` placeholders with plain text. */
export function translate(lang: Lang, key: MessageKey, params?: Params): string {
  const template = DICTS[lang][key] ?? zh[key] ?? key;
  if (!params) return template;
  return template.replace(/\{(\w+)\}/g, (whole, name: string) =>
    Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : whole,
  );
}

export function hasKey(key: string): key is MessageKey {
  return Object.prototype.hasOwnProperty.call(zh, key);
}

export function makeT(lang: Lang): T {
  return (key, params) => translate(lang, key, params);
}

const STORAGE_KEY = "ache.lang";

export function initialLang(): Lang {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "en" || saved === "zh-CN") return saved;
  } catch {
    // storage unavailable: fall through to the default
  }
  return "zh-CN";
}

export function saveLang(lang: Lang): void {
  try {
    localStorage.setItem(STORAGE_KEY, lang);
  } catch {
    // ignore
  }
}

export interface I18n {
  lang: Lang;
  t: T;
  setLang: (lang: Lang) => void;
}

export const I18nContext = createContext<I18n>({
  lang: "zh-CN",
  t: makeT("zh-CN"),
  setLang: () => {},
});

export function useI18n(): I18n {
  return useContext(I18nContext);
}
