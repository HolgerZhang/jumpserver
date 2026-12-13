<template>
  <el-dialog
    v-model="visible"
    :title="$t('AIOpsBinding.title')"
    width="min(448px, 92vw)"
    :before-close="dismiss"
    append-to-body
  >
    <div class="binding-reminder">
      <p>{{ $t('AIOpsBinding.reminder') }}</p>
      <p>{{ $t('AIOpsBinding.steps') }}</p>
      <small>{{ $t('AIOpsBinding.interval') }}</small>
      <div>
        <el-checkbox v-model="snooze">{{ $t('AIOpsBinding.snooze') }}</el-checkbox>
      </div>
    </div>
    <template #footer>
      <el-button @click="dismiss()">{{ $t('AIOpsBinding.later') }}</el-button>
      <el-button type="primary" @click="dismiss(true)">{{ $t('AIOpsBinding.go') }}</el-button>
    </template>
  </el-dialog>
</template>

<script>
const endpoint = '/api/v1/authentication/aiops-binding/reminder/'

export default {
  data() {
    return { visible: false, snooze: false }
  },
  async mounted() {
    const profile = this.$store.state.users.profile
    if (!profile?.id || profile.is_superuser || this.onBindingPage()) return
    try {
      const result = await this.$axios.post(
        endpoint,
        {},
        { disableFlashErrorMsg: true }
      )
      this.visible =
        result.show === true &&
        this.$store.state.users.profile?.id === profile.id &&
        !this.onBindingPage()
    } catch {
      // An unavailable reminder must not interrupt the workbench.
    }
  },
  methods: {
    onBindingPage() {
      return this.$route.path === '/profile/security' && this.$route.query.tab === 'AIOps'
    },
    async dismiss(goToBinding = false) {
      if (!this.visible) return
      this.visible = false
      if (this.snooze) {
        try {
          const result = await this.$axios.post(
            endpoint + '?snooze=1',
            {},
            { disableFlashErrorMsg: true }
          )
          if (!result.saved) this.$message.warning(this.$t('AIOpsBinding.saveFailed'))
        } catch {
          this.$message.warning(this.$t('AIOpsBinding.saveFailed'))
        }
      }
      // Element Plus passes a close callback for Escape and the close icon.
      if (goToBinding === true) {
        this.$router.push({ path: '/profile/security', query: { tab: 'AIOps' } })
      }
    }
  }
}
</script>

<style scoped>
.binding-reminder {
  line-height: 1.7;
}
.binding-reminder p {
  margin: 0 0 12px;
}
.binding-reminder small {
  color: var(--el-text-color-secondary);
}
</style>
