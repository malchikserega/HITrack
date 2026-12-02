import 'vuetify/styles'
import { createVuetify } from 'vuetify'
import { VAlert } from 'vuetify/components/VAlert'
import { VApp } from 'vuetify/components/VApp'
import { VAppBar, VAppBarNavIcon, VAppBarTitle } from 'vuetify/components/VAppBar'
import { VAutocomplete } from 'vuetify/components/VAutocomplete'
import { VAvatar } from 'vuetify/components/VAvatar'
import { VBreadcrumbs } from 'vuetify/components/VBreadcrumbs'
import { VBtn } from 'vuetify/components/VBtn'
import { VCard, VCardActions, VCardSubtitle, VCardText, VCardTitle } from 'vuetify/components/VCard'
import { VCheckbox, VCheckboxBtn } from 'vuetify/components/VCheckbox'
import { VChip } from 'vuetify/components/VChip'
import { VChipGroup } from 'vuetify/components/VChipGroup'
import { VDataTable, VDataTableServer } from 'vuetify/components/VDataTable'
import { VDialog } from 'vuetify/components/VDialog'
import { VDivider } from 'vuetify/components/VDivider'
import { VExpansionPanel, VExpansionPanels, VExpansionPanelText, VExpansionPanelTitle } from 'vuetify/components/VExpansionPanel'
import { VForm } from 'vuetify/components/VForm'
import { VCol, VContainer, VRow, VSpacer } from 'vuetify/components/VGrid'
import { VIcon } from 'vuetify/components/VIcon'
import { VImg } from 'vuetify/components/VImg'
import { VList, VListItem, VListItemSubtitle, VListItemTitle } from 'vuetify/components/VList'
import { VMain } from 'vuetify/components/VMain'
import { VNavigationDrawer } from 'vuetify/components/VNavigationDrawer'
import { VPagination } from 'vuetify/components/VPagination'
import { VProgressCircular } from 'vuetify/components/VProgressCircular'
import { VProgressLinear } from 'vuetify/components/VProgressLinear'
import { VRadio } from 'vuetify/components/VRadio'
import { VRadioGroup } from 'vuetify/components/VRadioGroup'
import { VSelect } from 'vuetify/components/VSelect'
import { VSheet } from 'vuetify/components/VSheet'
import { VSkeletonLoader } from 'vuetify/components/VSkeletonLoader'
import { VStepper } from 'vuetify/components/VStepper'
import { VSwitch } from 'vuetify/components/VSwitch'
import { VTable } from 'vuetify/components/VTable'
import { VTabs, VTab } from 'vuetify/components/VTabs'
import { VTextarea } from 'vuetify/components/VTextarea'
import { VTextField } from 'vuetify/components/VTextField'
import { VTooltip } from 'vuetify/components/VTooltip'
import { VWindow, VWindowItem } from 'vuetify/components/VWindow'
import { VExpandTransition } from 'vuetify/components/transitions'
import { icons } from './icons'

export default createVuetify({
  components: {
    VAlert,
    VApp,
    VAppBar, VAppBarNavIcon, VAppBarTitle,
    VAutocomplete,
    VAvatar,
    VBreadcrumbs,
    VBtn,
    VCard, VCardActions, VCardSubtitle, VCardText, VCardTitle,
    VCheckbox, VCheckboxBtn,
    VChip,
    VChipGroup,
    VDataTable, VDataTableServer,
    VDialog,
    VDivider,
    VExpansionPanel, VExpansionPanels, VExpansionPanelText, VExpansionPanelTitle,
    VForm,
    VCol, VContainer, VRow, VSpacer,
    VIcon,
    VImg,
    VList, VListItem, VListItemSubtitle, VListItemTitle,
    VMain,
    VNavigationDrawer,
    VPagination,
    VProgressCircular,
    VProgressLinear,
    VRadio,
    VRadioGroup,
    VSelect,
    VSheet,
    VSkeletonLoader,
    VStepper,
    VSwitch,
    VTable,
    VTabs, VTab,
    VTextarea,
    VTextField,
    VTooltip,
    VWindow, VWindowItem,
    VExpandTransition,
  },
  icons,
  theme: {
    defaultTheme: 'light',
    themes: {
      light: {
        colors: {
          background: '#FFFFFF',
          surface: '#FFFFFF',
          'surface-bright': '#FFFFFF',
          'surface-light': '#FFFFFF',
          'surface-variant': '#FFFFFF',
          primary: '#000000',      
          secondary: '#232526',
        }
      },
      dark: {
        dark: true,
        colors: {
          background: '#18191A',
          primary: '#FFFFFF',
          secondary: '#232526',
        }
      },
      matrix: {
        dark: true,
        colors: {
          background: '#000000',
          primary: '#39FF14',
          secondary: '#00FF41',
          surface: '#000000',
          error: '#39FF14',
          success: '#39FF14',
          warning: '#39FF14',
          info: '#39FF14',
        }
      }
    }
  }
}) 