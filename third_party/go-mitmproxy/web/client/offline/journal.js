import { React, ReactDOM, Table, Resizer, ResizerItem, FlowPreview } from './upstream-runtime.js'
import { makeApp } from './app.js'
import { makeViewFlow } from './card.js'
import { makeFindings } from './findings.js'
import { journalPreview } from './preview.js'

const ViewFlow = makeViewFlow(React, ResizerItem, makeFindings(React))
const App = makeApp(React, Table, Resizer, FlowPreview, ViewFlow, journalPreview)
ReactDOM.createRoot(document.getElementById('root')).render(React.createElement(App))
