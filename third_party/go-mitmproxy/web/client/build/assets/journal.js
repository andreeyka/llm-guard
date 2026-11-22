import { React, ReactDOM, Table, Resizer, ResizerItem } from './upstream-runtime.js'
import { makeApp } from './app.js'
import { makeViewFlow } from './card.js'
import { makeFindings } from './findings.js'

const ViewFlow = makeViewFlow(React, ResizerItem, makeFindings(React))
const App = makeApp(React, Table, Resizer, ViewFlow)
ReactDOM.createRoot(document.getElementById('root')).render(React.createElement(App))
