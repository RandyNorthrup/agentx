const SVG_NS = 'http://www.w3.org/2000/svg'

export type IconName =
  | 'logo'
  | 'shield'
  | 'chat'
  | 'file'
  | 'key'
  | 'bridge'
  | 'audit'
  | 'sun'
  | 'moon'
  | 'laptop'
  | 'plus'
  | 'lock'

interface PathSpec {
  d: string
  stroke?: string
  strokeWidth?: string
}

const ICON_PATHS: Record<Exclude<IconName, 'logo'>, readonly PathSpec[]> = {
  shield: [
    { d: 'M12 2L4 5v6c0 5.25 3.4 10.1 8 11.5 4.6-1.4 8-6.25 8-11.5V5l-8-3z' },
    { d: 'M9 12l2 2 4-4' },
  ],
  chat: [{ d: 'M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z' }],
  file: [{ d: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z' }, { d: 'M14 2v6h6' }],
  key: [
    { d: 'M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777z' },
    { d: 'M15.5 7.5l3 3L22 7l-3-3m-3.5 3.5L19 4' },
  ],
  bridge: [{ d: 'M4 16v-4a8 8 0 0 1 16 0v4' }, { d: 'M2 16h20' }, { d: 'M8 12v4M16 12v4' }],
  audit: [
    { d: 'M9 5H7a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2' },
    { d: 'M9 12h6M9 16h4' },
  ],
  sun: [
    { d: 'M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10z' },
    { d: 'M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2' },
  ],
  moon: [{ d: 'M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z' }],
  laptop: [{ d: 'M3 5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v10H3V5z' }, { d: 'M2 19h20' }],
  plus: [{ d: 'M12 5v14M5 12h14' }],
  lock: [{ d: 'M5 11h14v10H5z' }, { d: 'M8 11V7a4 4 0 0 1 8 0v4' }],
}

export function createIcon(name: IconName, className = 'icon'): SVGSVGElement {
  const svg = document.createElementNS(SVG_NS, 'svg')
  svg.setAttribute('class', className)
  svg.setAttribute('aria-hidden', 'true')
  svg.setAttribute('focusable', 'false')

  if (name === 'logo') {
    svg.setAttribute('viewBox', '0 0 64 64')
    const rect = document.createElementNS(SVG_NS, 'rect')
    rect.setAttribute('x', '2')
    rect.setAttribute('y', '2')
    rect.setAttribute('width', '60')
    rect.setAttribute('height', '60')
    rect.setAttribute('rx', '14')
    rect.setAttribute('class', 'logo-frame')
    svg.append(rect)

    const aPath = document.createElementNS(SVG_NS, 'path')
    aPath.setAttribute('d', 'M18 44 L32 16 L46 44')
    aPath.setAttribute('class', 'logo-primary')
    svg.append(aPath)

    const xPath = document.createElementNS(SVG_NS, 'path')
    xPath.setAttribute('d', 'M22 36 L42 22 M22 22 L42 36')
    xPath.setAttribute('class', 'logo-cross')
    svg.append(xPath)
    return svg
  }

  svg.setAttribute('viewBox', '0 0 24 24')
  svg.setAttribute('fill', 'none')
  svg.setAttribute('stroke', 'currentColor')
  svg.setAttribute('stroke-width', '2')
  svg.setAttribute('stroke-linecap', 'round')
  svg.setAttribute('stroke-linejoin', 'round')

  const paths = ICON_PATHS[name]
  for (const spec of paths) {
    const path = document.createElementNS(SVG_NS, 'path')
    path.setAttribute('d', spec.d)
    if (spec.stroke) {
      path.setAttribute('stroke', spec.stroke)
    }
    if (spec.strokeWidth) {
      path.setAttribute('stroke-width', spec.strokeWidth)
    }
    svg.append(path)
  }
  return svg
}
