import { t } from '@core/lib/i18n'

/** Draws a QR code from rows of "1" (dark) and "0" modules, with the
 *  four-module quiet zone, dark on light in every theme. */
export function QRCode({ rows }: { rows: string[] }) {
  const size = rows.length + 8
  return (
    <svg className="ui-qr" viewBox={`0 0 ${size} ${size}`} role="img" aria-label={t('access.qr_code_for_your_authenticator')} shapeRendering="crispEdges">
      <rect className="ui-qr-light" width={size} height={size} />
      {rows.flatMap((row, y) =>
        Array.from(row).map((module, x) =>
          module === '1' ? <rect className="ui-qr-dark" key={`${x}-${y}`} x={x + 4} y={y + 4} width={1} height={1} /> : null,
        ),
      )}
    </svg>
  )
}
