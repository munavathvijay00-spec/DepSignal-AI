import { test, expect } from "@playwright/test";

test("local scan, evidence, feed and offline recovery", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  const nav = (name: string) =>
    page.locator("nav").getByText(name, { exact: true }).click();
  await page.goto("/");
  await expect(page.getByText("No scans yet")).toBeVisible();
  await button("New project").click();
  await page.getByLabel("Project name").fill("Browser verification");
  await button("Create project").click();
  await page
    .getByLabel("Manifest", { exact: true })
    .setInputFiles("tests/requirements.txt");
  await button("Import").click();
  await expect(page.getByText(/2 dependencies imported/)).toBeVisible();
  await button("Run scan").click();
  await expect(button("GHSA-x84v-xcm2-53pg")).toBeVisible();
  await expect(page.getByText("unknown", { exact: true })).toBeVisible();
  await button("Run scan").click();
  await expect(
    page.getByLabel("Scan history", { exact: true }).locator("option"),
  ).toHaveCount(3);
  await page
    .getByLabel("Scan history", { exact: true })
    .selectOption({ index: 2 });
  await expect(button("Run scan")).toBeEnabled();
  await nav("Vulnerabilities");
  await page
    .getByRole("button", { name: /GHSA-x84v-xcm2-53pg/ })
    .first()
    .click();
  await expect(page.getByText("Range-specific fixes: 2.20.0")).toBeVisible();
  await expect(
    page.getByRole("dialog").getByText("CVE-2018-18074").first(),
  ).toBeVisible();
  await page.screenshot({ path: "test-results/advisory.png" });
  await button("Close details").click();
  await page.getByLabel("Search advisories").fill("CVE-2018-18074");
  await expect(
    page.locator("section").last().getByText("GHSA-x84v-xcm2-53pg"),
  ).toBeVisible();
  await nav("AI analyst");
  const ask = async (q: string) => {
    await page.getByLabel("Question").fill(q);
    await button("Ask").click();
  };
  const shortcut = page.locator(".prompts button").first();
  await shortcut.click();
  await expect(page.getByLabel("Question")).toHaveValue(
    await shortcut.innerText(),
  );
  await ask("requests authorization header redirect");
  await expect(page.locator("article a").first()).toHaveAttribute(
    "href",
    /^https:\/\/osv.dev\/vulnerability\//,
  );
  await page.getByLabel("Answer mode").selectOption("groq");
  await ask("CVE-2018-18074");
  await expect(page.getByText("Evidence only · fallback")).toBeVisible();
  const report = page.getByRole("region", { name: "Analyst report" });
  await expect(report).toBeFocused();
  await expect(report.locator("dd")).toHaveText([
    /GHSA-x84v-xcm2-53pg|PYSEC-2018-28/,
    "requests",
    "< 2.20.0",
    "2.20.0",
  ]);
  await expect(report.locator(".remediation")).toContainText(
    "For requests 2.19.0, review 2.20.0",
  );
  await expect(report).not.toContainText("range events:");
  await expect(report).toHaveCSS("opacity", "1");
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({ path: "test-results/analyst.png", fullPage: true });
  await ask("CVE-1900-0000");
  await expect(page.getByText("Insufficient evidence.")).toBeVisible();
  await page.route("**/ask", (r) => r.abort());
  await ask("CVE-2018-18074");
  await expect(page.getByRole("alert")).toContainText("Report unavailable");
  await page.unroute("**/ask");
  await page.route("**/scans?limit=1", (r) => r.abort());
  await ask("CVE-2018-18074");
  await expect(report.locator(".remediation")).toContainText(
    "Scan confirmation unavailable",
  );
  await page.unroute("**/scans?limit=1");
  await nav("Live intelligence");
  await button("Sync github/PyPI").click();
  await expect(page.getByText(/checked, .* changed/)).toBeVisible();
  await nav("Evaluation");
  await expect(
    page.getByText("Retrieval comparison", { exact: false }),
  ).toBeVisible();
  await expect(page.getByText("Live Groq · not evaluated")).toBeVisible();
  await expect(page.locator(".results tbody tr")).toHaveCount(3);
  await page.screenshot({
    path: "test-results/evaluation.png",
    fullPage: true,
  });
  await page.getByLabel("Question category").selectOption("unanswerable");
  await expect(page.getByText(/0 answerable of 10/)).toBeVisible();
  await nav("Overview");
  await expect(page.getByText("1 scanned")).toBeVisible();
  await page.screenshot({ path: "test-results/dashboard.png", fullPage: true });
  await page.setViewportSize({ width: 390, height: 840 });
  await expect(page.locator(".ocean")).toBeVisible();
  const wave = () =>
    page
      .locator(".ocean")
      .evaluate((el) => getComputedStyle(el, "::before").animationName);
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await expect.poll(wave).toBe("drift");
  await page.emulateMedia({ reducedMotion: "reduce" });
  await expect.poll(wave).toBe("none");
  await page.screenshot({ path: "test-results/mobile.png", fullPage: true });
  await button("Open menu").click();
  await page.keyboard.press("Escape");
  await expect(button("Open menu")).toBeFocused();
  for (const name of [
    "Projects",
    "Vulnerabilities",
    "AI analyst",
    "Live intelligence",
    "Evaluation",
    "Overview",
  ]) {
    await button("Open menu").click();
    await nav(name);
    if (name === "AI analyst") {
      await ask("CVE-2018-18074");
      await expect(page.locator(".response a").first()).toBeVisible();
      await expect(report).toHaveCSS("animation-name", "none");
      await expect(report.locator(".report-top")).toBeInViewport();
      await page.screenshot({
        path: "test-results/mobile-analyst.png",
        fullPage: true,
      });
    }
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(390);
  }
  await page.route("**/api/projects?*", (r) => r.abort());
  await button("Refresh workspace").click();
  await expect(page.getByRole("alert")).toBeVisible();
  await page.unroute("**/api/projects?*");
  await button("Retry").click();
  await expect(page.getByText("API connected")).toBeVisible();
  expect(errors).toEqual([]);
});
