const { chromium } = require('playwright');

(async () => {
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  await page.goto('http://localhost:3000', { waitUntil: 'networkidle' });
  
  // Click INC-BC8EC6A3A1
  await page.waitForSelector('text=INC-BC8EC6A3A1');
  await page.click('text=INC-BC8EC6A3A1');
  
  // Wait for React Flow to render
  await page.waitForSelector('.react-flow__edge-path', { timeout: 10000 }).catch(() => console.log("No edges found in 10s"));
  
  const edges = await page.evaluate(() => {
    return Array.from(document.querySelectorAll('.react-flow__edge-path')).map(e => ({
      stroke: e.getAttribute('stroke'),
      strokeWidth: e.getAttribute('stroke-width'),
      class: e.getAttribute('class'),
      d: e.getAttribute('d'),
      opacity: e.style.opacity,
    }));
  });
  
  console.log("Edges:", edges);
  await browser.close();
})();
