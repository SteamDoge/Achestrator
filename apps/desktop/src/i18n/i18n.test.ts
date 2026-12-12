import { describe, expect, it } from "vitest";
import { en } from "./en";
import { zh } from "./zh";
import { translate } from "./index";

function placeholders(s: string): string[] {
  return [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1] ?? "").sort();
}

describe("dictionaries", () => {
  it("have the same keys and non-empty values", () => {
    expect(Object.keys(en).sort()).toEqual(Object.keys(zh).sort());
    for (const [k, v] of Object.entries(en)) expect(v, k).not.toBe("");
  });

  it("use the same placeholders in both languages", () => {
    for (const k of Object.keys(zh) as (keyof typeof zh)[]) {
      expect(placeholders(en[k]), k).toEqual(placeholders(zh[k]));
    }
  });
});

describe("translate", () => {
  it("substitutes params as plain text and leaves unknown placeholders", () => {
    expect(translate("en", "jobs.progress", { done: 7, total: 10 })).toBe("Done 7/10");
    expect(translate("zh-CN", "jobs.progress", { done: 7, total: 10 })).toBe("完成 7/10");
    expect(translate("en", "reason.node_offline", { name: "<b>x</b>" })).toBe("<b>x</b> is offline");
    expect(translate("en", "reason.node_offline")).toBe("{name} is offline");
  });
});
