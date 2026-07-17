import { useState } from 'react'
import { isValidId, parseIdList } from '../api/ids'

export default function LauncherView({
  onResearch,
  onTriage
}: {
  onResearch: (id: string) => void
  onTriage: (ids: string[]) => void
}) {
  const [id, setId] = useState('')
  const [idError, setIdError] = useState('')
  const [list, setList] = useState('')
  const [listError, setListError] = useState('')
  const [invalid, setInvalid] = useState<string[]>([])

  function submitResearch() {
    const trimmed = id.trim()
    if (!isValidId(trimmed)) {
      setIdError('Enter a valid CVE (CVE-YYYY-NNNN…) or GHSA (GHSA-xxxx-xxxx-xxxx) identifier')
      return
    }
    onResearch(trimmed)
  }

  function submitTriage() {
    const { valid, invalid: bad } = parseIdList(list)
    setInvalid(bad)
    if (valid.length === 0) {
      setListError('Paste at least one valid CVE or GHSA identifier, one per line')
      return
    }
    setListError('')
    onTriage(valid)
  }

  return (
    <div className="view launcher">
      <section>
        <h2>Research a vulnerability</h2>
        <div className="row">
          <input
            type="text"
            placeholder="CVE-2024-3094 or GHSA-jfh8-c2jp-5v3q"
            value={id}
            onChange={(e) => {
              setId(e.target.value)
              setIdError('')
            }}
            onKeyDown={(e) => e.key === 'Enter' && submitResearch()}
            style={{ maxWidth: '24rem' }}
          />
          <button className="primary" onClick={submitResearch}>
            Analyze
          </button>
        </div>
        {idError && <p className="error">{idError}</p>}
      </section>
      <section>
        <h2>Triage a list</h2>
        <textarea
          placeholder={'CVE-2021-44228\nGHSA-jfh8-c2jp-5v3q\nCVE-2024-3094'}
          value={list}
          onChange={(e) => setList(e.target.value)}
        />
        <div className="row">
          <button className="primary" onClick={submitTriage}>
            Triage
          </button>
        </div>
        {invalid.length > 0 && <p className="error">Ignored invalid lines: {invalid.join(', ')}</p>}
        {listError && <p className="error">{listError}</p>}
      </section>
    </div>
  )
}
