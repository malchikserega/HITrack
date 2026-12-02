import { readFile } from 'node:fs/promises'
import { expect, test, type Page } from '@playwright/test'
import { strFromU8, unzipSync } from 'fflate'

const affected = 'registry.example.test/report-page-one-findings:1'
const clean = 'registry.example.test/report-page-two-clean:1'

async function signIn(page: Page) {
  const password = process.env.REPORT_TEST_PASSWORD
  if (!password) throw new Error('Seed the disposable browser test database and set REPORT_TEST_PASSWORD.')

  await page.goto('/login')
  await page.getByLabel('Username').fill('report-browser-test')
  await page.getByLabel('Password', { exact: true }).fill(password)
  await page.getByRole('button', { name: 'Sign In' }).click()
  await page.waitForURL('/')
}

test('selects images across pages and downloads the same findings as Image Detail', async ({ page }) => {
  await signIn(page)
  await page.goto('/reports')

  const affectedRow = page.getByRole('row').filter({ hasText: affected })
  const affectedLink = await affectedRow.getByRole('link').getAttribute('href')
  await affectedRow.getByRole('checkbox').check()
  await page.getByRole('button', { name: 'Next page' }).click()

  const cleanRow = page.getByRole('row').filter({ hasText: clean })
  const cleanLink = await cleanRow.getByRole('link').getAttribute('href')
  await cleanRow.getByRole('checkbox').check()
  await expect(page.getByText('2 images selected')).toBeVisible()
  await expect(page.getByText('1 clean', { exact: true })).toBeVisible()
  await expect(page.getByText('1 with findings', { exact: true })).toBeVisible()

  await page.getByRole('button', { name: 'Generate report', exact: true }).click()
  const downloadButton = page.getByRole('button', { name: 'Download Excel report' })
  await expect(downloadButton).toBeVisible()
  await page.reload()
  const downloadEvent = page.waitForEvent('download')
  await downloadButton.click()
  const download = await downloadEvent
  const workbook = unzipSync(await readFile(await download.path()))
  const findings = strFromU8(workbook['xl/worksheets/sheet1.xml'])
  const rows = await page.evaluate((xml) => {
    const document = new DOMParser().parseFromString(xml, 'application/xml')
    return Array.from(document.getElementsByTagName('row'), row =>
      Object.fromEntries(Array.from(row.getElementsByTagName('c'), cell => [
        cell.getAttribute('r')?.replace(/\d+$/, ''),
        cell.textContent?.trim(),
      ])),
    )
  }, findings)
  expect(rows.find(row => row.A === affected)?.E).toBe('CVE-2024-0001')
  expect(rows.find(row => row.A === clean)).toEqual({ A: clean })

  for (const [href, expected] of [[affectedLink, 1], [cleanLink, 0]] as const) {
    expect(href).toBeTruthy()
    await page.goto(href!)
    const findingsResponse = page.waitForResponse(response =>
      response.url().includes(`${href}/vulnerabilities/`) && response.request().method() === 'GET',
    )
    await page.getByRole('tab', { name: 'Vulnerabilities' }).click()
    const detail = await (await findingsResponse).json()
    expect(detail.count).toBe(expected)
    if (expected) await expect(page.getByText('CVE-2024-0001', { exact: true })).toBeVisible()
    else await expect(page.getByText('No vulnerabilities found', { exact: true })).toBeVisible()
  }
})


test('recovers cluster progress polling after a failed request', async ({ page }) => {
  await signIn(page)
  await page.goto('/clusters')

  let polls = 0
  await page.route('**/api/clusters/*/scan-progress/', route => {
    polls += 1
    return polls === 1 ? route.fulfill({ status: 503, json: { detail: 'Temporary failure' } }) : route.continue()
  })
  await page.getByRole('button', { name: 'Browser progress cluster' }).click()
  await expect(page.getByText('Registry pull timed out')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Retry scan' })).toBeVisible()
  const warning = page.getByText('Could not refresh scan progress. Retrying automatically.')
  await expect(warning).toBeVisible()
  await expect(warning).toBeHidden({ timeout: 10000 })
  expect(polls).toBeGreaterThanOrEqual(2)
})
